from __future__ import annotations

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(os.path.dirname(TESTS_DIR), "ha_service_guard")
if PLUGIN_DIR not in sys.path:
    sys.path.insert(0, PLUGIN_DIR)
