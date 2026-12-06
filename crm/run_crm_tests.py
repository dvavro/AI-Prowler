"""Run the CRM test suite: python run_crm_tests.py"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
sys.path.insert(0, HERE)
sys.exit(pytest.main(["-q", "-p", "no:cacheprovider", os.path.join(HERE, "tests")]))
