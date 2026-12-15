"""Tests for config.py."""

import importlib
import os
import unittest
from unittest import mock

import config


class TestConfig(unittest.TestCase):

    def tearDown(self):
        # Reload config with the real environment so other tests see normal values.
        importlib.reload(config)

    def test_db_path_is_inside_data_dir(self):
        self.assertEqual(config.DB_PATH.parent, config.DATA_DIR)

    def test_data_dir_exists(self):
        self.assertTrue(config.DATA_DIR.is_dir())

    def test_delay_with_and_without_key(self):
        with mock.patch.dict(os.environ, {"NVD_API_KEY": "dummy-key"}):
            importlib.reload(config)
            self.assertEqual(config.NVD_DELAY_SECONDS, 1.0)

        with mock.patch.dict(os.environ):
            os.environ.pop("NVD_API_KEY", None)
            importlib.reload(config)
            self.assertEqual(config.NVD_DELAY_SECONDS, 6.0)

    def test_max_window_days_is_120(self):
        self.assertEqual(config.NVD_MAX_WINDOW_DAYS, 120)


if __name__ == "__main__":
    unittest.main()
