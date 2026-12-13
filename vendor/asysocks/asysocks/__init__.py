#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#

import logging

# ADscan: a library never installs its own handler or level. The import-time
# StreamHandler printed raw "<time> <name> INFO ..." lines on the operator terminal
# whenever the package was imported after the logging bridge was set up
# (adscan_internal/services/native_log_taming.py owns routing). Locked by
# tests/unit/vendor/test_no_import_time_log_handlers.py.
logger = logging.getLogger('asysocks')
