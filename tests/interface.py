#!/usr/bin/env python3
"""Tests for the Windows Registry object interfaces."""

import unittest

from dfwinreg import definitions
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

    def testRecurseKeys(self):
        """Tests the RecurseKeys function."""
        registry_file = fake.FakeWinRegistryFile()
        self.assertEqual(list(registry_file.RecurseKeys()), [])

        registry_file.AddKeyByPath("\\", fake.FakeWinRegistryKey("Software"))
        registry_file.AddKeyByPath("\\Software", fake.FakeWinRegistryKey("Microsoft"))
        self.assertEqual(
            [registry_key.path for registry_key in registry_file.RecurseKeys()],
            ["\\", "\\Software", "\\Software\\Microsoft"],
        )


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

    def testRecurseKeys(self):
        """Tests the RecurseKeys function."""
        root_key = fake.FakeWinRegistryKey("Root")
        child_key = fake.FakeWinRegistryKey("Child")
        child_key.AddSubkey("Leaf", fake.FakeWinRegistryKey("Leaf"))
        root_key.AddSubkey("Child", child_key)

        self.assertEqual(
            [registry_key.name for registry_key in root_key.RecurseKeys()],
            ["Root", "Child", "Leaf"],
        )


class WinRegistryValueTest(test_lib.BaseTestCase):
    """Tests for the Windows Registry value interface."""

    def testDataTypeString(self):
        """Tests the data_type_string property."""
        registry_value = fake.FakeWinRegistryValue("Test", data_type=definitions.REG_SZ)
        self.assertEqual(registry_value.data_type_string, "REG_SZ")

        unknown_value = fake.FakeWinRegistryValue("Test", data_type=99)
        self.assertEqual(unknown_value.data_type_string, "UNKNOWN")

    def testDataIsBinaryData(self):
        """Tests the DataIsBinaryData function."""
        self.assertTrue(
            fake.FakeWinRegistryValue(
                "Test", data_type=definitions.REG_BINARY
            ).DataIsBinaryData()
        )
        self.assertFalse(
            fake.FakeWinRegistryValue(
                "Test", data_type=definitions.REG_SZ
            ).DataIsBinaryData()
        )

    def testDataIsInteger(self):
        """Tests the DataIsInteger function."""
        for data_type in (
            definitions.REG_DWORD,
            definitions.REG_DWORD_BIG_ENDIAN,
            definitions.REG_QWORD,
        ):
            self.assertTrue(
                fake.FakeWinRegistryValue("Test", data_type=data_type).DataIsInteger()
            )

        self.assertFalse(
            fake.FakeWinRegistryValue(
                "Test", data_type=definitions.REG_SZ
            ).DataIsInteger()
        )

    def testDataIsMultiString(self):
        """Tests the DataIsMultiString function."""
        self.assertTrue(
            fake.FakeWinRegistryValue(
                "Test", data_type=definitions.REG_MULTI_SZ
            ).DataIsMultiString()
        )
        self.assertFalse(
            fake.FakeWinRegistryValue(
                "Test", data_type=definitions.REG_SZ
            ).DataIsMultiString()
        )

    def testDataIsString(self):
        """Tests the DataIsString function."""
        for data_type in (definitions.REG_SZ, definitions.REG_EXPAND_SZ):
            self.assertTrue(
                fake.FakeWinRegistryValue("Test", data_type=data_type).DataIsString()
            )

        for data_type in (definitions.REG_BINARY, definitions.REG_LINK):
            self.assertFalse(
                fake.FakeWinRegistryValue("Test", data_type=data_type).DataIsString()
            )


if __name__ == "__main__":
    unittest.main()
