"""Deterministic adaptive engine-portfolio scheduler for AIFuzz.

The scheduler implements a discounted UCB1 bandit over a small set of fuzzing
engines (for example ``libfuzzer``, ``aflplusplus`` and ``honggfuzz``).  It is
pure Python, has no external dependencies, and never uses wall-clock time or
unseeded randomness, so a given sequence of ``update`` calls always produces
the same selection sequence and state.

Public API
----------
``EngineScheduler(engines, seed=None, min_slice_sec=5.0, max_slice_sec=60.0,
decay=0.95, exploration=sqrt(2))``

* ``select(available=None) -> str``
    Pick the next engine.  Unvisited available engines are explored first
    (in a deterministic seed-derived order); afterwards the highest UCB1 score
    wins with a deterministic tie-break.
* ``slice_seconds(engine=None) -> float``
    Deterministically choose a bounded slice duration in
    ``[min_slice_sec, max_slice_sec]`` for an engine.
* ``next_slice(available=None) -> dict``
    Convenience wrapper returning ``{"engine": ..., "seconds": ...}``.
* ``update(engine, reward, seconds, meta=None)``
    Record one slice.  ``reward`` is either a finite non-negative number or a
    mapping of raw metrics accepted by :func:`compute_reward`.
* ``state() -> dict``
    JSON-serialisable snapshot (allocations, rewards, pulls, config).
* ``summary() -> str``
    Human-readable deterministic summary.
* :func:`compute_reward` / :func:`reward_from_metrics`
    Combine coverage gain per second, crash yield and throughput with bounded
    normalisation into a finite reward in ``[0, 1]``.

``Scheduler``, ``AdaptiveScheduler``, ``UCBScheduler`` and
``EnginePortfolioScheduler`` are aliases for :class:`EngineScheduler`.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
from collections.abc import Iterable, Mapping

__all__ = [
    "EngineScheduler",
    "Scheduler",
    "AdaptiveScheduler",
    "UCBScheduler",
    "EnginePortfolioScheduler",
    "PortfolioScheduler",
    "compute_reward",
    "reward_from_metrics",
    "combine_reward",
]


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _finite_nonneg(name, value):
    if not _is_number(value):
        raise ValueError("%s must be a finite number" % name)
    value = float(value)
    if not math.isfinite(value) or value < 0.0:
        raise ValueError("%s must be a finite non-negative number" % name)
    return value


def _finite_positive(name, value):
    if not _is_number(value):
        raise ValueError("%s must be a finite positive number" % name)
    value = float(value)
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError("%s must be a finite positive number" % name)
    return value


def _bounded_unit(value):
    """Map a non-negative value into [0, 1) via x / (1 + x)."""
    if value <= 0.0:
        return 0.0
    out = value / (1.0 + value)
    if not math.isfinite(out):
        return 1.0
    return max(0.0, min(1.0, out))


def compute_reward(coverage_gain=0.0, crashes=0.0, execs=0.0, seconds=1.0,
                   *, throughput=None, coverage_delta=None, crash_count=None,
                   coverage_weight=0.5, crash_weight=0.35,
                   throughput_weight=0.15, throughput_scale=1000.0):
    """Combine raw slice metrics into a bounded, finite reward in ``[0, 1]``.

    Components (each individually normalised into ``[0, 1)``):

    * coverage: ``coverage_gain / seconds`` passed through ``x / (1 + x)``
    * crashes: ``crashes / (seconds / 60)`` (crashes per minute) passed
      through ``x / (1 + x)``
    * throughput: executions per second passed through
      ``x / (x + throughput_scale)``; if ``throughput`` is omitted it is
      derived from ``execs / seconds`` and is ``0`` when no exec count is
      available.

    The weighted average is divided by the sum of weights, so the result is
    always finite and in ``[0, 1]``.  Invalid (non-finite, negative, boolean
    or non-numeric) inputs raise ``ValueError``.
    """
    if coverage_delta is not None:
        coverage_gain = coverage_delta
    if crash_count is not None:
        crashes = crash_count
    coverage_gain = _finite_nonneg("coverage_gain", coverage_gain)
    crashes = _finite_nonneg("crashes", crashes)
    execs = _finite_nonneg("execs", execs)
    seconds = _finite_positive("seconds", seconds)
    if throughput is None:
        throughput_value = execs / seconds
    else:
        throughput_value = _finite_nonneg("throughput", throughput)

    cw = _finite_nonneg("coverage_weight", coverage_weight)
    kw = _finite_nonneg("crash_weight", crash_weight)
    tw = _finite_nonneg("throughput_weight", throughput_weight)
    total_weight = cw + kw + tw
    if not math.isfinite(total_weight) or total_weight <= 0.0:
        raise ValueError("reward weights must have a positive finite sum")
    scale = _finite_positive("throughput_scale", throughput_scale)

    coverage_rate = coverage_gain / seconds
    crash_rate_per_min = crashes / (seconds / 60.0)
    cov_norm = _bounded_unit(coverage_rate)
    crash_norm = _bounded_unit(crash_rate_per_min)
    if throughput_value <= 0.0:
        tp_norm = 0.0
    else:
        denom = throughput_value + scale
        tp_norm = throughput_value / denom if denom > 0.0 else 0.0
        tp_norm = max(0.0, min(1.0, tp_norm))

    reward = (cw * cov_norm + kw * crash_norm + tw * tp_norm) / total_weight
    if not math.isfinite(reward):
        reward = 1.0
    return max(0.0, min(1.0, reward))


reward_from_metrics = compute_reward
combine_reward = compute_reward


class EngineScheduler:
    """Deterministic discounted UCB1 scheduler over engine names."""

    def __init__(self, engines=None, seed=None, min_slice_sec=5.0,
                 max_slice_sec=60.0, decay=0.95, exploration=math.sqrt(2.0),
                 *, engine_names=None):
        if engines is None and engine_names is not None:
            engines = engine_names
        elif engines is not None and engine_names is not None:
            raise ValueError("pass either engines or engine_names, not both")
        if isinstance(engines, (str, bytes)) or not isinstance(engines, Iterable):
            raise ValueError("engines must be a non-empty sequence of names")
        names = list(engines)
        if not names:
            raise ValueError("engines must not be empty")
        seen = set()
        clean = []
        for name in names:
            if not isinstance(name, str) or not name.strip():
                raise ValueError("engine names must be non-empty strings")
            if name in seen:
                raise ValueError("duplicate engine name: %s" % name)
            seen.add(name)
            clean.append(name)
        if seed is not None:
            if isinstance(seed, bool) or not isinstance(seed, (int, str)):
                raise ValueError("seed must be an int, a string, or None")
        min_slice_sec = _finite_positive("min_slice_sec", min_slice_sec)
        max_slice_sec = _finite_positive("max_slice_sec", max_slice_sec)
        if max_slice_sec < min_slice_sec:
            raise ValueError("max_slice_sec must be >= min_slice_sec")
        if not _is_number(decay):
            raise ValueError("decay must be a finite number in (0, 1]")
        decay = float(decay)
        if not math.isfinite(decay) or decay <= 0.0 or decay > 1.0:
            raise ValueError("decay must be a finite number in (0, 1]")
        if not _is_number(exploration):
            raise ValueError("exploration must be a finite non-negative number")
        exploration = float(exploration)
        if not math.isfinite(exploration) or exploration < 0.0:
            raise ValueError("exploration must be a finite non-negative number")

        self.engine_names = list(clean)
        self.seed = seed
        self.min_slice_sec = min_slice_sec
        self.max_slice_sec = max_slice_sec
        self.decay = decay
        self.exploration = exploration

        # Deterministic tie-break order: engine declaration order when no seed
        # is supplied, otherwise a stable hash order derived from the seed.
        if seed is None:
            tie_order = list(clean)
        else:
            tie_order = sorted(
                clean,
                key=lambda name: (
                    hashlib.sha256(("%s\x00%s" % (seed, name)).encode("utf-8")).hexdigest(),
                    clean.index(name),
                ),
            )
        self._tie_rank = {name: i for i, name in enumerate(tie_order)}
        self._stats = {}
        for name in clean:
            self._stats[name] = {
                "pulls": 0,
                "total_reward": 0.0,
                "decayed_reward": 0.0,
                "decayed_pulls": 0.0,
                "total_seconds": 0.0,
                "last_reward": None,
                "last_meta": None,
                "meta": None,
            }
        self._total_updates = 0
        self._total_seconds = 0.0

    # ------------------------------------------------------------------
    # Selection
    # ------------------------------------------------------------------
    def _available(self, available):
        if available is None:
            return list(self.engine_names)
        if isinstance(available, (str, bytes)) or not isinstance(available, Iterable):
            raise ValueError("available must be an iterable of engine names or None")
        result = []
        seen = set()
        for name in available:
            if not isinstance(name, str):
                raise ValueError("available engine names must be strings")
            if name not in self._stats:
                raise ValueError("unknown engine in available: %s" % name)
            if name not in seen:
                seen.add(name)
                result.append(name)
        if not result:
            raise ValueError("available must contain at least one known engine")
        return result

    def _ucb_score(self, name, total_decayed_pulls):
        st = self._stats[name]
        if st["decayed_pulls"] <= 0.0:
            return 0.0
        mean = st["decayed_reward"] / st["decayed_pulls"]
        bonus = self.exploration * math.sqrt(
            math.log(total_decayed_pulls + 1.0) / st["decayed_pulls"]
        )
        score = mean + bonus
        return score if math.isfinite(score) else mean

    def select(self, available=None):
        """Return the next engine name without mutating scheduler state."""
        candidates = self._available(available)
        unvisited = [name for name in candidates if self._stats[name]["pulls"] == 0]
        if unvisited:
            return min(unvisited, key=lambda name: self._tie_rank[name])
        total_decayed = sum(self._stats[name]["decayed_pulls"]
                            for name in self.engine_names)
        best_name = None
        best_key = None
        for name in candidates:
            score = self._ucb_score(name, total_decayed)
            if not math.isfinite(score):
                score = 0.0
            key = (score, -self._tie_rank[name])
            if best_key is None or key > best_key:
                best_key = key
                best_name = name
        return best_name

    def slice_seconds(self, engine=None):
        """Deterministically pick a bounded slice length for ``engine``.

        Starts at ``min_slice_sec`` and grows smoothly with the number of
        completed slices toward ``max_slice_sec``.  If ``engine`` is None the
        current ``select()`` winner is used.
        """
        if engine is None:
            engine = self.select()
        if not isinstance(engine, str) or engine not in self._stats:
            raise ValueError("unknown engine: %r" % (engine,))
        pulls = self._stats[engine]["pulls"]
        span = self.max_slice_sec - self.min_slice_sec
        if span <= 0.0:
            return self.min_slice_sec
        frac = pulls / (pulls + 2.0)
        value = self.min_slice_sec + span * frac
        return max(self.min_slice_sec, min(self.max_slice_sec, value))

    def next_slice(self, available=None):
        """Return ``{"engine": name, "seconds": slice_seconds}``."""
        engine = self.select(available=available)
        return {"engine": engine, "seconds": self.slice_seconds(engine)}

    # ------------------------------------------------------------------
    # Updates
    # ------------------------------------------------------------------
    def update(self, engine, reward, seconds, meta=None):
        """Record one slice for ``engine`` and update discounted UCB stats."""
        if not isinstance(engine, str) or engine not in self._stats:
            raise ValueError("unknown engine: %r" % (engine,))
        seconds = _finite_positive("seconds", seconds)
        if isinstance(reward, Mapping):
            allowed = {"coverage_gain", "coverage_delta", "crashes",
                       "crash_count", "execs", "throughput", "seconds"}
            unknown = sorted(set(reward) - allowed)
            if unknown:
                raise ValueError("unknown reward metric keys: %s"
                                 % ", ".join(str(k) for k in unknown))
            metrics = dict(reward)
            metrics.pop("seconds", None)
            reward = compute_reward(seconds=seconds, **metrics)
        else:
            reward = _finite_nonneg("reward", reward)
            # Rewards produced by compute_reward are bounded to [0, 1]; clamp
            # arbitrary large finite inputs so internal state stays bounded.
            reward = min(1.0, reward)
        if meta is not None:
            if not isinstance(meta, Mapping):
                raise ValueError("meta must be a JSON-serialisable mapping or None")
            try:
                encoded = json.dumps(meta, allow_nan=False, sort_keys=True)
                meta = json.loads(encoded)
            except (TypeError, ValueError) as exc:
                raise ValueError("meta must be JSON-serialisable: %s" % exc)

        # Apply decay to every arm so stale rewards fade even if other arms
        # are selected; decay == 1.0 is ordinary un-discounted UCB1.
        for name in self.engine_names:
            st = self._stats[name]
            st["decayed_reward"] *= self.decay
            st["decayed_pulls"] *= self.decay

        st = self._stats[engine]
        st["pulls"] += 1
        st["total_reward"] += reward
        st["decayed_reward"] += reward
        st["decayed_pulls"] += 1.0
        st["total_seconds"] += seconds
        st["last_reward"] = reward
        st["last_meta"] = copy.deepcopy(meta) if meta is not None else None
        st["meta"] = copy.deepcopy(meta) if meta is not None else None
        self._total_updates += 1
        self._total_seconds += seconds
        return None

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------
    def state(self):
        """Return a deterministic JSON-serialisable snapshot."""
        engines_state = {}
        allocations = {}
        for name in self.engine_names:
            st = self._stats[name]
            pulls = st["pulls"]
            mean = (st["decayed_reward"] / st["decayed_pulls"]
                    if st["decayed_pulls"] > 0.0 else 0.0)
            avg = st["total_reward"] / pulls if pulls else 0.0
            pct = (st["total_seconds"] / self._total_seconds * 100.0
                   if self._total_seconds > 0.0 else 0.0)
            engines_state[name] = {
                "pulls": pulls,
                "total_reward": st["total_reward"],
                "mean_reward": mean,
                "avg_reward": avg,
                "decayed_reward": st["decayed_reward"],
                "decayed_pulls": st["decayed_pulls"],
                "total_seconds": st["total_seconds"],
                "last_reward": st["last_reward"],
                "last_meta": copy.deepcopy(st["last_meta"]),
                "meta": copy.deepcopy(st["meta"]),
            }
            allocations[name] = {
                "seconds": st["total_seconds"],
                "allocation_pct": pct,
                "slices": pulls,
                "total_reward": st["total_reward"],
                "mean_reward": mean,
                "avg_reward": avg,
                "last_reward": st["last_reward"],
            }
        rewards = {
            name: {
                "total_reward": engines_state[name]["total_reward"],
                "mean_reward": engines_state[name]["mean_reward"],
                "avg_reward": engines_state[name]["avg_reward"],
                "last_reward": engines_state[name]["last_reward"],
            }
            for name in self.engine_names
        }
        return {
            "schema_version": 1,
            "mode": "adaptive",
            "algorithm": "discounted-ucb1",
            "engine_names": list(self.engine_names),
            "engines": copy.deepcopy(engines_state),
            "allocations": allocations,
            "rewards": rewards,
            "total_updates": self._total_updates,
            "total_slices": self._total_updates,
            "total_seconds": self._total_seconds,
            "config": {
                "seed": self.seed,
                "min_slice_sec": self.min_slice_sec,
                "max_slice_sec": self.max_slice_sec,
                "decay": self.decay,
                "exploration": self.exploration,
            },
        }

    def summary(self):
        """Return a deterministic human-readable multi-line summary."""
        st = self.state()
        lines = [
            "adaptive scheduler: algorithm=discounted-ucb1 slices=%d seconds=%.2f"
            % (st["total_slices"], st["total_seconds"]),
        ]
        for name in st["engine_names"]:
            alloc = st["allocations"][name]
            lines.append(
                "  %-12s slices=%d seconds=%.2f (%.1f%%) mean_reward=%.4f"
                % (name, alloc["slices"], alloc["seconds"],
                   alloc["allocation_pct"], alloc["mean_reward"])
            )
        return "\n".join(lines)

    def summary_dict(self):
        """Return structured summary metrics (same shape as ``state()``)."""
        return self.state()

    # Reward helpers exposed on the class for convenience.
    compute_reward = staticmethod(compute_reward)
    reward_from_metrics = staticmethod(compute_reward)
    reward = staticmethod(compute_reward)


Scheduler = EngineScheduler
AdaptiveScheduler = EngineScheduler
UCBScheduler = EngineScheduler
EnginePortfolioScheduler = EngineScheduler
PortfolioScheduler = EngineScheduler
