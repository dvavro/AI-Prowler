"""Run the CRM test suite: python run_crm_tests.py  (or name test files: python run_crm_tests.py test_crm_calendar.py)"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
sys.path.insert(0, HERE)
targets = [os.path.join(HERE, "tests", a) for a in sys.argv[1:]] or [os.path.join(HERE, "tests")]
sys.exit(pytest.main(["-q", "-p", "no:cacheprovider", *targets]))
