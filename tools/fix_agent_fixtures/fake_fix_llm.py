#!/usr/bin/env python3
"""Deterministic scripted LLM fixture for AIFuzz fix-agent validation.

Reads the prompt on stdin and emits a unified diff that fixes the planted bug
in harness/examples/l6_demo/parser.c. Used for CI/Colab reproducibility without
a real model.
"""
import sys

sys.stdin.read()
PATCH = """```diff
--- a/parser.c
+++ b/parser.c
@@ -8,5 +8,5 @@
     if (!p) return 0;
     /* Planted heap-buffer-overflow: 16 bytes past an 8-byte allocation. */
-    *(volatile char *)(p + 16) = 1;
+    *(volatile char *)(p + 4) = 1;
     free(p);
     return 1;
```
"""
sys.stdout.write(PATCH)
