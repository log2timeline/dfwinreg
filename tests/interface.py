#!/usr/bin/env python3
"""Tests for the Windows Registry object interfaces."""

import unittest

from dfwinreg import fake
from dfwinreg import key_paths

from tests import test_lib


class WinRegistryFileTest(test_lib.BaseTestCase):
    """Tests for the Windows Registry file interface."""

    # pylint: disable=protected-access

    def testGetRelativeKeyPath(self):
        """Tests the _GetRelativeKeyPath function."""
        registry_file = fake.FakeWinRegistryFile(key_path_prefix="HKEY_LOCAL_MACHINE")

        self.assertEqual(
            registry_file._GetRelativeKeyPath("HKEY_LOCAL_MACHINE\\Software"),
            "\\Software",
        )
        self.assertEqual(registry_file._GetRelativeKeyPath("\\Software"), "\\Software")
        self.assertIsNone(registry_file._GetRelativeKeyPath("Software"))
        self.assertIsNone(
            registry_file._GetRelativeKeyPath("HKEY_LOCAL_MACHINESoftware")
        )

        # Test with a key path prefix that starts with a path separator.
        registry_file.SetKeyPathPrefix("\\Prefix")
        self.assertEqual(registry_file._GetRelativeKeyPath("\\Prefix\\Sub"), "\\Sub")
        self.assertEqual(registry_file._GetRelativeKeyPath("\\Other"), "\\Other")
        self.assertIsNone(registry_file._GetRelativeKeyPath("Other"))

    # TODO: add tests for RecurseKeys


class WinRegistryKeyTest(test_lib.BaseTestCase):
    """Tests for the Windows Registry key interface."""

    def testPath(self):
        """Tests the path property is cached and follows prefix changes."""
        parent_key = fake.FakeWinRegistryKey(
            "HKEY_LOCAL_MACHINE", key_path_prefix="HKEY_LOCAL_MACHINE"
        )
        registry_key = fake.FakeWinRegistryKey("Software")

        calls = []
        original_function = key_paths.AppendKeyPathSegment

        def _CountingAppendKeyPathSegment(parent_path, name):
            calls.append((parent_path, name))
            return original_function(parent_path, name)

        key_paths.AppendKeyPathSegment = _CountingAppendKeyPathSegment
        try:
            self.assertEqual(registry_key.path, "\\")
            self.assertEqual(registry_key.path, "\\")
            self.assertEqual(len(calls), 1)

            # Adding the key to a parent changes the path.
            parent_key.AddSubkey("Software", registry_key)
            calls.clear()
            self.assertEqual(registry_key.path, "HKEY_LOCAL_MACHINE\\Software")
            self.assertEqual(registry_key.path, "HKEY_LOCAL_MACHINE\\Software")
            self.assertEqual(len(calls), 1)
        finally:
            key_paths.AppendKeyPathSegment = original_function

    # TODO: add tests for RecurseKeys


class WinRegistryValueTest(test_lib.BaseTestCase):
    """Tests for the Windows Registry value interface."""

    # TODO: add tests for DataIsBinaryData
    # TODO: add tests for DataIsInteger
    # TODO: add tests for DataIsMultiString
    # TODO: add tests for DataIsString


if __name__ == "__main__":
    unittest.main()
