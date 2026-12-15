"""Tests for scope.py: the guard that keeps scans inside the lab."""

import unittest
from unittest import mock

import scope

LAB = ["192.168.56.0/24"]


class TestScope(unittest.TestCase):

    def test_empty_lab_refuses_everything(self):
        with mock.patch("config.LAB_NETWORKS", []):
            with self.assertRaises(scope.ScopeError):
                scope.check_target("192.168.56.101")

    def test_host_inside_lab_allowed(self):
        with mock.patch("config.LAB_NETWORKS", LAB):
            self.assertEqual(scope.check_host("192.168.56.101"), "192.168.56.101")

    def test_lab_subnet_allowed(self):
        with mock.patch("config.LAB_NETWORKS", LAB):
            scope.check_target("192.168.56.0/28")

    def test_outside_refused(self):
        with mock.patch("config.LAB_NETWORKS", LAB):
            for target in ("192.168.57.1", "8.8.8.8", "10.0.0.1", "127.0.0.1"):
                with self.subTest(target=target), self.assertRaises(scope.ScopeError):
                    scope.check_target(target)

    def test_network_bigger_than_lab_refused(self):
        with mock.patch("config.LAB_NETWORKS", LAB):
            with self.assertRaises(scope.ScopeError):
                scope.check_target("192.168.0.0/16")

    def test_hostnames_refused(self):
        with mock.patch("config.LAB_NETWORKS", LAB):
            for target in ("example.com", "localhost", "metasploitable", "192.168.56.101; rm -rf /"):
                with self.subTest(target=target), self.assertRaises(scope.ScopeError):
                    scope.check_target(target)

    def test_public_lab_network_rejected(self):
        with mock.patch("config.LAB_NETWORKS", ["8.8.8.0/24"]):
            with self.assertRaises(scope.ScopeError):
                scope.check_target("8.8.8.8")

    def test_check_host_rejects_network(self):
        with mock.patch("config.LAB_NETWORKS", LAB):
            with self.assertRaises(scope.ScopeError):
                scope.check_host("192.168.56.0/28")


if __name__ == "__main__":
    unittest.main()
