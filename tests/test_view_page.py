"""
The challenge window script (assets/view.js): late answers and timers of a
challenge that was closed never change the challenge opened next. The
checks run in Node.js (tests/js/view_page_test.js); skipped without node.
"""
import os
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))


@pytest.mark.skipif(shutil.which('node') is None, reason='node is not installed')
def test_challenge_window_script():
    result = subprocess.run(['node', os.path.join(HERE, 'js', 'view_page_test.js')],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
