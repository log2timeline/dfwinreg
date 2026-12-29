#!/usr/bin/env python3
"""This file contains the tests for the Windows Registry library."""

import os
import unittest
import weakref

from dfwinreg import creg
from dfwinreg import definitions
from dfwinreg import fake
from dfwinreg import interface
from dfwinreg import regf
from dfwinreg import registry
from dfwinreg import registry_searcher
from dfwinreg import virtual

from tests import test_lib


class TestWinRegistryKeyPathPrefixMismatch(registry.WinRegistry):
    """Windows Registry for testing key path prefix mismatch."""

    def _GetFileByPath(self, key_path_upper):
        """Retrieves a Windows Registry file for a specific path.

        Args:
          key_path_upper (str): Windows Registry key path, in upper case with
              a resolved root key alias.

        Returns:
          tuple: containing:

          * str: upper case key path prefix.
          * WinRegistryFile: corresponding Windows Registry file or None if not
              available.
        """
        _, registry_file = super()._GetFileByPath(key_path_upper)
        return "BOGUS", registry_file


class CountingWinRegistryFile:
    """Windows Registry file stub without any keys that counts its usage.

    Attributes:
      close_count (int): number of times the file was closed.
      get_key_count (int): number of times a key was looked up.
    """

    def __init__(self):
        """Initializes the Windows Registry file stub."""
        super().__init__()
        self.close_count = 0
        self.get_key_count = 0

    def Close(self):
        """Closes the Windows Registry file."""
        self.close_count += 1

    def GetKeyByPath(self, key_path):  # pylint: disable=unused-argument
        """Counts a lookup of a key for a specific path, no key is available.

        Args:
          key_path (str): Windows Registry key path.
        """
        self.get_key_count += 1

    def SetKeyPathPrefix(self, key_path_prefix):  # pylint: disable=unused-argument
        """Sets the Windows Registry key path prefix.

        Args:
          key_path_prefix (str): Windows Registry key path prefix.
        """


class CountingWinRegistryFileReader(interface.WinRegistryFileReader):
    """Windows Registry file reader that opens CountingWinRegistryFile."""

    def __init__(self):
        """Initializes the Windows Registry file reader."""
        super().__init__()
        self.opened_files = []

    def Open(self, path, ascii_codepage="cp1252"):
        """Opens a Windows Registry file stub.

        Args:
          path (str): path of the Windows Registry file.
          ascii_codepage (Optional[str]): ASCII string codepage.

        Returns:
          CountingWinRegistryFile: Windows Registry file stub.
        """
        registry_file = CountingWinRegistryFile()
        self.opened_files.append(registry_file)
        return registry_file


class ErrorWinRegistryFileReader(interface.WinRegistryFileReader):
    """Windows Registry file reader that raises OSError."""

    def Open(self, path, ascii_codepage="cp1252"):
        """Raises OSError when opening a Windows Registry file.

        Args:
          path (str): path of the Windows Registry file.
          ascii_codepage (Optional[str]): ASCII string codepage.

        Raises:
          OSError: always, for testing.
        """
        raise OSError("raised for testing purposes.")


class TestREGFWinRegistryFileReader(interface.WinRegistryFileReader):
    """Windows Registry file reader that reads a single test file."""

    def __init__(self):
        """Initializes a file Windows Registry file reader."""
        super().__init__()
        self._file_objects = []

    def __del__(self):
        """Cleans up the Windows Registry file reader."""
        while self._file_objects:
            file_object = self._file_objects.pop(0)
            file_object.close()

    def Open(self, path, ascii_codepage="cp1252"):
        """Opens the Windows Registry file specified by the path.

        Args:
          path (str): path of the Windows Registry file.
          ascii_codepage (Optional[str]): ASCII string codepage.

        Returns:
          WinRegistryFile: Windows Registry file or None.
        """
        if not os.path.exists(path):
            return None

        registry_file = regf.REGFWinRegistryFile(ascii_codepage=ascii_codepage)

        file_object = open(path, "rb")  # pylint: disable=consider-using-with

        try:
            # If open is successful Registry file will manage the file object.
            registry_file.Open(file_object)
        except OSError:
            file_object.close()
            file_object = None
            registry_file = None

        self._file_objects.append(file_object)

        return registry_file


class TestREGFWinRegistryFileReaderMapped(TestREGFWinRegistryFileReader):
    """Windows Registry file reader that maps Windows paths to test files."""

    _MAPPED_PATHS = {
        "%SystemRoot%\\System32\\config\\SAM": (
            os.path.join(test_lib.TEST_DATA_PATH, "SAM")
        ),
        "%SystemRoot%\\System32\\config\\SECURITY": (
            os.path.join(test_lib.TEST_DATA_PATH, "SECURITY")
        ),
        "%SystemRoot%\\System32\\config\\SOFTWARE": (
            os.path.join(test_lib.TEST_DATA_PATH, "SOFTWARE")
        ),
        "%SystemRoot%\\System32\\config\\SYSTEM": (
            os.path.join(test_lib.TEST_DATA_PATH, "SYSTEM")
        ),
        "%UserProfile%\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat": (
            os.path.join(test_lib.TEST_DATA_PATH, "UsrClass.dat")
        ),
        "%UserProfile%\\NTUSER.DAT": (
            os.path.join(test_lib.TEST_DATA_PATH, "NTUSER.DAT")
        ),
    }

    def Open(self, path, ascii_codepage="cp1252"):
        """Opens the Windows Registry file specified by the path.

        Args:
          path (str): path of the Windows Registry file.
          ascii_codepage (Optional[str]): ASCII string codepage.

        Returns:
          WinRegistryFile: Windows Registry file or None.

        Raises:
          SkipTest: if the Windows Registry file does not exist and the test
              should be skipped.
        """
        test_file_path = self._MAPPED_PATHS.get(path)
        if test_file_path is None:
            return None

        return super().Open(test_file_path, ascii_codepage=ascii_codepage)


class RegistryTest(test_lib.BaseTestCase):
    """Tests for the Windows Registry library."""

    # pylint: disable=protected-access

    def _CreateFakeSoftwareFile(self):
        """Creates a fake SOFTWARE file with classes.

        Returns:
          FakeWinRegistryFile: fake Windows Registry file.
        """
        registry_file = fake.FakeWinRegistryFile()
        registry_file.AddKeyByPath("\\Classes", fake.FakeWinRegistryKey(".txt"))
        registry_file.AddKeyByPath(
            "\\Classes\\.txt", fake.FakeWinRegistryKey("ShellNew")
        )
        registry_file.Open(None)

        return registry_file

    def _CreateFakeClassesRootRegistry(self):
        """Creates a Windows Registry with a fake SOFTWARE file with classes.

        Returns:
          WinRegistry: Windows Registry.
        """
        win_registry = registry.WinRegistry()
        win_registry.MapFile(
            "HKEY_LOCAL_MACHINE\\Software", self._CreateFakeSoftwareFile()
        )

        return win_registry

    def testGetCachedFileByPath(self):
        """Tests the _GetCachedFileByPath function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry()

        # Note that _GetCachedFileByPath expects the key path to be in upper case.
        key_path = "HKEY_LOCAL_MACHINE\\SYSTEM"

        key_path_prefix, registry_file = win_registry._GetCachedFileByPath(key_path)
        self.assertIsNone(key_path_prefix)
        self.assertIsNone(registry_file)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        key_path_prefix, registry_file = win_registry._GetCachedFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNotNone(registry_file)

        # Prefix must match on a path-segment boundary.
        key_path_prefix, registry_file = win_registry._GetCachedFileByPath(
            "HKEY_LOCAL_MACHINE\\SYSTEMEXTRA"
        )
        self.assertIsNone(key_path_prefix)
        self.assertIsNone(registry_file)

    def testGetCachedUserFileByPath(self):
        """Tests the _GetCachedUserFileByPath function."""
        win_registry = registry.WinRegistry()
        profile_path = "C:\\Users\\Test\\NTUSER.DAT"

        self.assertIsNone(win_registry._GetCachedUserFileByPath(profile_path.upper()))

        registry_file = CountingWinRegistryFile()
        win_registry.MapUserFile(profile_path, registry_file)

        self.assertIs(
            win_registry._GetCachedUserFileByPath(profile_path.upper()), registry_file
        )

    def testGetUserFileByPath(self):
        """Tests the _GetUserFileByPath function."""
        ntuser_test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )

        registry_file = win_registry._GetUserFileByPath(ntuser_test_path + ".bogus")
        self.assertIsNone(registry_file)
        self.assertEqual(len(win_registry._user_registry_files), 0)

        registry_file = win_registry._GetUserFileByPath(ntuser_test_path)
        self.assertIsNotNone(registry_file)

        # The opened file is cached and reused.
        cached_registry_file = win_registry._GetCachedUserFileByPath(
            ntuser_test_path.upper()
        )
        self.assertIs(cached_registry_file, registry_file)

        registry_file2 = win_registry._GetUserFileByPath(ntuser_test_path)
        self.assertIs(registry_file2, registry_file)

        # Test when opening the user file raises OSError.
        win_registry = registry.WinRegistry(
            registry_file_reader=ErrorWinRegistryFileReader()
        )
        registry_file = win_registry._GetUserFileByPath(ntuser_test_path)
        self.assertIsNone(registry_file)

    def testGetUsersVirtualKeyOpensUserFileOnce(self):
        """Tests that repeated HKEY_USERS lookups open the user file once."""
        ntuser_test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_test_path)

        software_test_path = self._GetTestFilePath(["SOFTWARE"])
        self._SkipIfPathNotExists(software_test_path)

        class CountingFileReader(TestREGFWinRegistryFileReader):
            """File reader that counts opens of NTUSER.DAT."""

            def __init__(self):
                """Initializes a counting file reader."""
                super().__init__()
                self.ntuser_open_count = 0

            def Open(self, path, ascii_codepage="cp1252"):
                """Opens the Windows Registry file specified by the path."""
                if path.upper().endswith("NTUSER.DAT"):
                    self.ntuser_open_count += 1
                    path = ntuser_test_path
                return super().Open(path, ascii_codepage=ascii_codepage)

        file_reader = CountingFileReader()
        win_registry = registry.WinRegistry(registry_file_reader=file_reader)
        win_registry.OpenAndMapFile(software_test_path)

        for _ in range(3):
            registry_key = win_registry._GetUsersVirtualKey("\\S-1-5-18")
            self.assertIsNotNone(registry_key)
            self.assertEqual(registry_key.path, "HKEY_USERS\\S-1-5-18")

            # HKEY_USERS\.DEFAULT is an alias of S-1-5-18 and shares the file but
            # keys must carry the key path prefix that was looked up.
            registry_key = win_registry._GetUsersVirtualKey("\\.DEFAULT")
            self.assertIsNotNone(registry_key)
            self.assertEqual(registry_key.path, "HKEY_USERS\\.DEFAULT")

        self.assertEqual(file_reader.ntuser_open_count, 1)

    def testGetCandidateFileMappingsByPath(self):
        """Tests the _GetCandidateFileMappingsByPath function."""
        win_registry = registry.WinRegistry()

        # Note that _GetCandidateFileMappingsByPath expects the key path to be in
        # upper case.
        key_path = "HKEY_USERS"
        mappings = list(win_registry._GetCandidateFileMappingsByPath(key_path))
        self.assertEqual(len(mappings), 1)

        key_path = "HKEY_BOGUS\\SYSTEM"
        mappings = list(win_registry._GetCandidateFileMappingsByPath(key_path))
        self.assertEqual(len(mappings), 0)

        key_path = "HKEY_CURRENT_USER\\SOFTWARE\\CLASSES"
        mappings = list(win_registry._GetCandidateFileMappingsByPath(key_path))
        self.assertEqual(len(mappings), 3)

        # Prefix must match on a path-segment boundary.
        key_path = "HKEY_CURRENT_USER\\SOFTWARE\\CLASSESEXTRA"
        mappings = list(win_registry._GetCandidateFileMappingsByPath(key_path))
        self.assertEqual(len(mappings), 1)

    def testGetKeyByPathFromFile(self):
        """Tests the _GetKeyByPathFromFile function."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        # Test an existing key.
        registry_key = win_registry._GetKeyByPathFromFile(
            "HKEY_CURRENT_USER\\Software\\Microsoft"
        )
        self.assertIsNotNone(registry_key)

        # Test a non-existing key.
        registry_key = win_registry._GetKeyByPathFromFile(
            "HKEY_CURRENT_USER\\Software\\Bogus"
        )
        self.assertIsNone(registry_key)

        # Test a non-existing key outside the Registry file.
        registry_key = win_registry._GetKeyByPathFromFile(
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001"
        )
        self.assertIsNone(registry_key)

    def testGetClassesRootVirtualKey(self):
        """Tests the _GetClassesRootVirtualKey function."""
        win_registry = registry.WinRegistry()

        registry_key = win_registry._GetClassesRootVirtualKey("\\.txt")
        self.assertIsNone(registry_key)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReaderMapped()
        )

        registry_key = win_registry._GetClassesRootVirtualKey("\\")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.name, "HKEY_CLASSES_ROOT")
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT")

        registry_key = win_registry._GetClassesRootVirtualKey("\\.txt")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.name, ".txt")
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.txt")

        registry_key = win_registry._GetClassesRootVirtualKey("\\Bogus")
        self.assertIsNone(registry_key)

        with self.assertRaises(RuntimeError):
            win_registry._GetClassesRootVirtualKey(".txt")

        with self.assertRaises(RuntimeError):
            win_registry._GetClassesRootVirtualKey("")

    def testGetClassesRootVirtualKeyWithFakeFile(self):
        """Tests the _GetClassesRootVirtualKey function with a fake file."""
        win_registry = self._CreateFakeClassesRootRegistry()

        registry_key = win_registry._GetClassesRootVirtualKey("\\")
        self.assertIsInstance(registry_key, virtual.VirtualWinRegistryKey)
        self.assertEqual(registry_key.name, "HKEY_CLASSES_ROOT")
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT")

        # The resolved key is not wrapped in a second virtual key.
        self.assertIsInstance(registry_key._registry_key, fake.FakeWinRegistryKey)
        self.assertEqual(registry_key.number_of_subkeys, 1)

        registry_key = win_registry._GetClassesRootVirtualKey("\\.txt")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.name, ".txt")
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.txt")

        registry_key = win_registry._GetClassesRootVirtualKey("\\Bogus")
        self.assertIsNone(registry_key)

        # Test key path suffixes with successive key path separators.
        registry_key = win_registry._GetClassesRootVirtualKey("\\\\")
        self.assertIsNone(registry_key)

        registry_key = win_registry._GetClassesRootVirtualKey("\\\\.txt")
        self.assertIsNone(registry_key)

        with self.assertRaises(RuntimeError):
            win_registry._GetClassesRootVirtualKey(".txt")

    def testGetKeyByPathFromFileWithKeyPathUpper(self):
        """Tests _GetKeyByPathFromFile does not upper-case a given key path."""

        class CountingPath(str):
            """String that counts upper() calls."""

            upper_calls = 0

            def upper(self):
                """Upper-cases the string and counts the call."""
                CountingPath.upper_calls += 1
                return super().upper()

        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        key_path = CountingPath("HKEY_CURRENT_USER\\Software\\Microsoft")
        registry_key = win_registry._GetKeyByPathFromFile(
            key_path, key_path_upper=str(key_path).upper()
        )
        self.assertIsNotNone(registry_key)
        self.assertEqual(CountingPath.upper_calls, 0)

        registry_key = win_registry._GetKeyByPathFromFile(key_path)
        self.assertIsNotNone(registry_key)
        self.assertEqual(CountingPath.upper_calls, 1)

    def testFileMappingKeyPathPrefixUpper(self):
        """Tests the file mapping and virtual key upper case key path prefixes."""
        for mapping in registry.WinRegistry._REGISTRY_FILE_MAPPINGS:
            self.assertEqual(
                mapping.key_path_prefix_upper, mapping.key_path_prefix.upper()
            )

        for (
            virtual_key_path,
            virtual_key_path_length,
            _,
        ) in registry.WinRegistry._VIRTUAL_KEYS_UPPER:
            self.assertEqual(virtual_key_path, virtual_key_path.upper())
            self.assertGreater(virtual_key_path_length, 0)

    def testGetUsersVirtualKey(self):
        """Tests the _GetUsersVirtualKey function."""
        ntuser_test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_test_path)

        software_test_path = self._GetTestFilePath(["SOFTWARE"])
        self._SkipIfPathNotExists(software_test_path)

        win_registry = registry.WinRegistry()

        registry_key = win_registry._GetUsersVirtualKey("\\S-1-5-18")
        self.assertIsNone(registry_key)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )

        registry_file = win_registry._OpenFile(ntuser_test_path)
        profile_path = "%SystemRoot%\\System32\\config\\systemprofile\\NTUSER.DAT"
        win_registry.MapUserFile(profile_path, registry_file)

        win_registry.OpenAndMapFile(software_test_path)

        registry_key = win_registry._GetUsersVirtualKey("\\S-1-5-18")
        self.assertIsNotNone(registry_key)

        expected_key_path = "HKEY_USERS\\S-1-5-18"
        self.assertEqual(registry_key.path, expected_key_path)

        registry_key = win_registry._GetUsersVirtualKey(
            "\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion"
        )
        self.assertIsNotNone(registry_key)

        expected_key_path = (
            "HKEY_USERS\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion"
        )
        self.assertEqual(registry_key.path, expected_key_path)

        registry_key = win_registry._GetUsersVirtualKey("\\.DEFAULT")
        self.assertIsNotNone(registry_key)

        expected_key_path = "HKEY_USERS\\.DEFAULT"
        self.assertEqual(registry_key.path, expected_key_path)

        with self.assertRaises(RuntimeError):
            win_registry._GetUsersVirtualKey(".DEFAULT")

        with self.assertRaises(RuntimeError):
            win_registry._GetUsersVirtualKey("")

        # Test with user_profile_list_key not set.
        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(ntuser_test_path)

        win_registry._registry_files["HKEY_LOCAL_MACHINE\\SOFTWARE"] = None

        registry_key = win_registry._GetUsersVirtualKey("\\S-1-5-18")
        self.assertIsNone(registry_key)

    def testGetUsersVirtualKeyProfileListLookup(self):
        """Tests that _GetUsersVirtualKey looks up the profile by name."""
        ntuser_test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_test_path)

        usrclass_test_path = self._GetTestFilePath(["UsrClass.dat"])
        self._SkipIfPathNotExists(usrclass_test_path)

        class ProfileListKey(fake.FakeWinRegistryKey):
            """Profile list key that fails when its subkeys are enumerated."""

            def GetSubkeys(self):
                """Retrieves all subkeys.

                Raises:
                  AssertionError: always, since the subkeys must not be scanned.
                """
                raise AssertionError("ProfileList scanned linearly.")

        profile_list_key = ProfileListKey("ProfileList")
        for name in range(50):
            profile_list_key.AddSubkey(
                f"S-1-5-21-{name:d}", fake.FakeWinRegistryKey(f"S-1-5-21-{name:d}")
            )

        profile_key = fake.FakeWinRegistryKey("S-1-5-18")
        profile_key.AddValue(
            fake.FakeWinRegistryValue(
                "ProfileImagePath",
                data="C:\\systemprofile\\".encode("utf-16-le")[:-2],
                data_type=definitions.REG_SZ,
            )
        )
        profile_list_key.AddSubkey("S-1-5-18", profile_key)

        # Profile without ProfileImagePath value.
        profile_list_key.AddSubkey("S-1-5-19", fake.FakeWinRegistryKey("S-1-5-19"))

        # Profile with empty ProfileImagePath value.
        empty_profile_key = fake.FakeWinRegistryKey("S-1-5-20")
        empty_profile_key.AddValue(
            fake.FakeWinRegistryValue(
                "ProfileImagePath", data=b"", data_type=definitions.REG_SZ
            )
        )
        profile_list_key.AddSubkey("S-1-5-20", empty_profile_key)

        # Profile whose NTUSER.DAT cannot be opened.
        missing_profile_key = fake.FakeWinRegistryKey("S-1-5-22")
        missing_profile_key.AddValue(
            fake.FakeWinRegistryValue(
                "ProfileImagePath",
                data="C:\\missing".encode("utf-16-le"),
                data_type=definitions.REG_SZ,
            )
        )
        profile_list_key.AddSubkey("S-1-5-22", missing_profile_key)

        # Profile with invalid (non-string) ProfileImagePath value.
        int_profile_key = fake.FakeWinRegistryKey("S-1-5-24")
        int_profile_key.AddValue(
            fake.FakeWinRegistryValue(
                "ProfileImagePath",
                data=b"\x01\x00\x00\x00",
                data_type=definitions.REG_DWORD,
            )
        )
        profile_list_key.AddSubkey("S-1-5-24", int_profile_key)

        # Profile with corrupt ProfileImagePath value that fails to decode.
        corrupt_profile_key = fake.FakeWinRegistryKey("S-1-5-25")
        corrupt_profile_key.AddValue(
            fake.FakeWinRegistryValue(
                "ProfileImagePath",
                data=b"\xff",
                data_type=definitions.REG_SZ,
            )
        )
        profile_list_key.AddSubkey("S-1-5-25", corrupt_profile_key)

        # Profile with ProfileImagePath ending in a trailing separator.
        trailing_profile_key = fake.FakeWinRegistryKey("S-1-5-26")
        trailing_profile_key.AddValue(
            fake.FakeWinRegistryValue(
                "ProfileImagePath",
                data="C:\\systemprofile\\".encode("utf-16-le"),
                data_type=definitions.REG_SZ,
            )
        )
        profile_list_key.AddSubkey("S-1-5-26", trailing_profile_key)

        # Profile with ProfileImagePath containing only separators.
        separator_profile_key = fake.FakeWinRegistryKey("S-1-5-27")
        separator_profile_key.AddValue(
            fake.FakeWinRegistryValue(
                "ProfileImagePath",
                data="\\".encode("utf-16-le"),
                data_type=definitions.REG_SZ,
            )
        )
        profile_list_key.AddSubkey("S-1-5-27", separator_profile_key)

        class ProfileListWinRegistry(registry.WinRegistry):
            """Windows Registry that serves a fake ProfileList key."""

            def GetKeyByPath(self, key_path):
                """Retrieves the key for a specific path."""
                if key_path == self._USER_PROFILE_LIST_KEY_PATH:
                    return profile_list_key
                return super().GetKeyByPath(key_path)

        win_registry = ProfileListWinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )
        registry_file = win_registry._OpenFile(ntuser_test_path)
        win_registry.MapUserFile("C:\\systemprofile\\NTUSER.DAT", registry_file)

        usrclass_file = win_registry._OpenFile(usrclass_test_path)
        win_registry.MapUserFile(
            "C:\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat",
            usrclass_file,
        )

        registry_key = win_registry._GetUsersVirtualKey("\\S-1-5-18")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_USERS\\S-1-5-18")

        registry_key = win_registry._GetUsersVirtualKey("\\S-1-5-18_Classes")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_USERS\\S-1-5-18_CLASSES")

        registry_key = win_registry._GetVirtualKeyByPath("HKEY_USERS\\S-1-5-18")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_USERS\\S-1-5-18")

        registry_key = win_registry._GetUsersVirtualKey("\\.DEFAULT")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_USERS\\.DEFAULT")

        registry_key = win_registry._GetUsersVirtualKey("\\S-1-5-26")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_USERS\\S-1-5-26")

        for sid in (
            "\\S-1-5-19",
            "\\S-1-5-20",
            "\\S-1-5-22",
            "\\S-1-5-23",
            "\\S-1-5-24",
            "\\S-1-5-25",
            "\\S-1-5-27",
        ):
            self.assertIsNone(win_registry._GetUsersVirtualKey(sid))

    def testGetUsersVirtualKeyEmptyUserSkipsProfileList(self):
        """Tests HKEY_USERS root lookup does not open SOFTWARE."""
        probed_paths = []

        class TrackingFileReader(interface.WinRegistryFileReader):
            """File reader that records probed paths."""

            def Open(self, path, ascii_codepage="cp1252"):
                """Records the path and returns None."""
                probed_paths.append(path)

        win_registry = registry.WinRegistry(registry_file_reader=TrackingFileReader())
        self.assertIsNone(win_registry.GetKeyByPath("HKEY_USERS"))
        self.assertEqual(probed_paths, ["%SystemRoot%\\USER.DAT"])

        # _GetVirtualKeyByPath must match on a segment boundary and handle
        # bare root virtual key names without raising RuntimeError.
        self.assertIsNone(win_registry._GetVirtualKeyByPath("HKEY_USERS_EXTRA\\Foo"))
        self.assertIsNone(win_registry._GetVirtualKeyByPath("HKEY_USERS"))
        self.assertIsNone(win_registry._GetVirtualKeyByPath("HKEY_CLASSES_ROOT"))

    def testGetFileByPath(self):
        """Tests the _GetFileByPath function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        # Test mapped file with key path prefix.
        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        key_path = "HKEY_LOCAL_MACHINE\\SYSTEM"

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNotNone(registry_file)

        # Test mapped file without key path prefix.
        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )

        registry_file = win_registry._OpenFile(test_path)
        win_registry.MapFile("", registry_file)

        key_path = "HKEY_LOCAL_MACHINE\\SYSTEM"

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNone(registry_file)

        # Test without mapped file.
        win_registry = registry.WinRegistry()

        key_path = "HKEY_LOCAL_MACHINE\\SYSTEM"

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNone(registry_file)

        # Test when opening a candidate file raises OSError.
        win_registry = registry.WinRegistry(
            registry_file_reader=ErrorWinRegistryFileReader()
        )

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNone(registry_file)

        # Tests open file based on predefined mapping.
        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReaderMapped()
        )

        key_path = "HKEY_LOCAL_MACHINE\\SYSTEM"

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNotNone(registry_file)

        key_path = "HKEY_CURRENT_USER"

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNotNone(registry_file)

        key_path = "HKEY_CURRENT_USER\\SOFTWARE\\CLASSES"

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNotNone(registry_file)

        # Tests open file based on predefined mapping in reversed order.
        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReaderMapped()
        )

        key_path = "HKEY_CURRENT_USER\\SOFTWARE\\CLASSES"

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNotNone(registry_file)

        key_path = "HKEY_CURRENT_USER"

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNotNone(registry_file)

    def testGetFileByPathClosesNonMatchingFiles(self):
        """Tests that _GetFileByPath closes files that do not match."""
        file_reader = CountingWinRegistryFileReader()
        win_registry = registry.WinRegistry(registry_file_reader=file_reader)

        key_path = "HKEY_LOCAL_MACHINE\\SYSTEM"

        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertIsNone(registry_file)

        self.assertGreater(len(file_reader.opened_files), 0)
        for opened_file in file_reader.opened_files:
            # Probing stops on the first missing unique key and the file is closed.
            self.assertEqual(opened_file.get_key_count, 1)
            self.assertEqual(opened_file.close_count, 1)

    def testGetFileByPathClosesDuplicateMatchingFiles(self):
        """Tests that _GetFileByPath closes extra matching files of equal length."""

        class MatchingFakeWinRegistryFile(fake.FakeWinRegistryFile):
            """Fake Windows Registry file that counts Close calls."""

            def __init__(self):
                """Initializes the fake Windows Registry file."""
                super().__init__()
                self.close_count = 0

            def Close(self):
                """Closes the Windows Registry file."""
                self.close_count += 1
                super().Close()

        class DuplicateUsrClassFileReader(interface.WinRegistryFileReader):
            """File reader returning matching files for both UsrClass paths."""

            def __init__(self):
                """Initializes the file reader."""
                super().__init__()
                self.opened_files = []

            def Open(self, path, ascii_codepage="cp1252"):
                """Opens a fake Windows Registry file."""
                if not path.endswith("UsrClass.dat"):
                    return None

                registry_file = MatchingFakeWinRegistryFile()
                registry_file.AddKeyByPath(
                    "\\Local Settings\\Software\\Microsoft\\Windows",
                    fake.FakeWinRegistryKey("CurrentVersion"),
                )
                registry_file.AddKeyByPath(
                    "\\Software\\Microsoft\\Windows",
                    fake.FakeWinRegistryKey("CurrentVersion"),
                )
                registry_file.Open(None)
                self.opened_files.append(registry_file)
                return registry_file

        file_reader = DuplicateUsrClassFileReader()
        win_registry = registry.WinRegistry(registry_file_reader=file_reader)

        key_path = "HKEY_CURRENT_USER\\SOFTWARE\\CLASSES"
        key_path_prefix, registry_file = win_registry._GetFileByPath(key_path)
        self.assertEqual(key_path_prefix, key_path)
        self.assertEqual(len(file_reader.opened_files), 2)
        self.assertIs(registry_file, file_reader.opened_files[0])
        self.assertEqual(file_reader.opened_files[0].close_count, 0)
        self.assertEqual(file_reader.opened_files[1].close_count, 1)

    def testGetKeyByPathOnNTUserDat(self):
        """Tests the GetKeyByPath function on a NTUSER.DAT file."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        # Test an existing key.
        registry_key = win_registry.GetKeyByPath(
            "HKEY_CURRENT_USER\\Software\\Microsoft"
        )
        self.assertIsNotNone(registry_key)

        # Test a non-existing key.
        registry_key = win_registry.GetKeyByPath("HKEY_CURRENT_USER\\Software\\Bogus")
        self.assertIsNone(registry_key)

        # Fallback to NTUSER.DAT when UsrClass.dat is absent must keep
        # HKEY_CURRENT_USER as prefix (not return NTUSER.DAT's root key).
        key_path_prefix, cached_file = win_registry._GetFileByPath(
            "HKEY_CURRENT_USER\\SOFTWARE\\CLASSES"
        )
        self.assertEqual(key_path_prefix, "HKEY_CURRENT_USER")
        self.assertIsNotNone(cached_file)
        registry_key = win_registry.GetKeyByPath("HKEY_CURRENT_USER\\Software\\Classes")
        self.assertIsNone(registry_key)

        # Test a non-existing root.
        with self.assertRaises(RuntimeError):
            win_registry.GetKeyByPath("HKEY_BOGUS\\Software\\Bogus")

        # Test a non-existing key outside the Registry file.
        registry_key = win_registry.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001"
        )
        self.assertIsNone(registry_key)

    def testGetKeyByPathOnSystem(self):
        """Tests the GetKeyByPath function on a SYSTEM file."""
        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReaderMapped()
        )

        # Test an existing key.
        registry_key = win_registry.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001"
        )
        self.assertIsNotNone(registry_key)

        self.assertEqual(registry_key.path, "HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001")

        registry_key = win_registry.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Enum"
        )
        self.assertIsNotNone(registry_key)

        self.assertEqual(
            registry_key.path, "HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Enum"
        )

        # Test a virtual key.
        registry_key = win_registry.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet"
        )
        self.assertIsNotNone(registry_key)

        self.assertEqual(
            registry_key.path, "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet"
        )

        # Test a subkey of a virtual key.
        registry_key = win_registry.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Enum"
        )
        self.assertIsNotNone(registry_key)

        self.assertEqual(
            registry_key.path, "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Enum"
        )

        # Test a non-existing key.
        registry_key = win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System\\Bogus")
        self.assertIsNone(registry_key)

        # Tests Current value is not an integer.
        win_registry = TestWinRegistryKeyPathPrefixMismatch(
            registry_file_reader=TestREGFWinRegistryFileReaderMapped()
        )

        with self.assertRaises(RuntimeError):
            win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System\\ControlSet001")

    def testGetKeyByPathOnClassesRoot(self):
        """Tests the GetKeyByPath function on HKEY_CLASSES_ROOT."""
        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReaderMapped()
        )

        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.name, "HKEY_CLASSES_ROOT")
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT")
        self.assertEqual(registry_key.number_of_subkeys, 3434)

        # Machine-only key from SOFTWARE.
        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.txt")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.txt")

        registry_value = registry_key.GetValueByName("PerceivedType")
        self.assertIsNotNone(registry_value)

        # User-only key from UsrClass.dat.
        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.divx")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.divx")

        # Key present in both UsrClass.dat and SOFTWARE (merged view).
        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.3gp")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.3gp")
        self.assertIsInstance(registry_key._registry_key, virtual.MergedWinRegistryKey)

        # Test the HKCR root key alias.
        registry_key = win_registry.GetKeyByPath("HKCR\\.txt")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.name, ".txt")
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.txt")

        # Test a non-existing key.
        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\Bogus")
        self.assertIsNone(registry_key)

        # Test key paths with successive key path separators.
        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\\\")
        self.assertIsNone(registry_key)

        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\\\.txt")
        self.assertIsNone(registry_key)

        registry_key = win_registry.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\Software\\Classes\\\\.txt"
        )
        self.assertIsNone(registry_key)

        # Test without a SOFTWARE Windows Registry file.
        win_registry = registry.WinRegistry()

        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.txt")
        self.assertIsNone(registry_key)

    def testGetKeyByPathOnClassesRootWithFakeFile(self):
        """Tests the GetKeyByPath function on HKEY_CLASSES_ROOT with a fake file."""
        win_registry = self._CreateFakeClassesRootRegistry()

        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.name, "HKEY_CLASSES_ROOT")
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT")

        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.txt")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.name, ".txt")
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.txt")

        sub_registry_key = registry_key.GetSubkeyByName("ShellNew")
        self.assertIsNotNone(sub_registry_key)
        self.assertEqual(sub_registry_key.path, "HKEY_CLASSES_ROOT\\.txt\\ShellNew")

        registry_key = win_registry.GetKeyByPath("HKCR\\.txt\\ShellNew")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.txt\\ShellNew")

        # The key under HKEY_LOCAL_MACHINE keeps its own path.
        registry_key = win_registry.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt"
        )
        self.assertIsNotNone(registry_key)
        self.assertEqual(
            registry_key.path, "HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt"
        )

        registry_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\Bogus")
        self.assertIsNone(registry_key)

        # Test key paths with successive key path separators.
        for key_path in (
            "HKEY_CLASSES_ROOT\\\\",
            "HKEY_CLASSES_ROOT\\\\.txt",
            "HKCR\\\\",
            "HKCR\\\\.txt",
        ):
            registry_key = win_registry.GetKeyByPath(key_path)
            self.assertIsNone(registry_key)

    def testGetRegistryFileMappingOnNTUserDat(self):
        """Tests the GetRegistryFileMapping function on a NTUSER.DAT file."""
        dat_test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(dat_test_path)

        log_test_path = self._GetTestFilePath(["NTUSER.DAT.LOG"])
        self._SkipIfPathNotExists(log_test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )

        registry_file = win_registry._OpenFile(dat_test_path)

        try:
            key_path_prefix = win_registry.GetRegistryFileMapping(registry_file)
            self.assertEqual(key_path_prefix, "HKEY_CURRENT_USER")

        finally:
            registry_file.Close()

        registry_file = win_registry._OpenFile(log_test_path)

        try:
            key_path_prefix = win_registry.GetRegistryFileMapping(registry_file)
            self.assertEqual(key_path_prefix, "")

        finally:
            registry_file.Close()

        key_path_prefix = win_registry.GetRegistryFileMapping(None)
        self.assertEqual(key_path_prefix, "")

    def testGetRegistryFileMappingOnSystem(self):
        """Tests the GetRegistryFileMapping function on a SYSTEM file."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )

        registry_file = win_registry._OpenFile(test_path)

        try:
            key_path_prefix = win_registry.GetRegistryFileMapping(registry_file)
            self.assertEqual(key_path_prefix, "HKEY_LOCAL_MACHINE\\System")

        finally:
            registry_file.Close()

    def testGetRegistryFileMappingStopsOnFirstMissingKey(self):
        """Tests that GetRegistryFileMapping stops probing on the first miss."""
        win_registry = registry.WinRegistry()

        registry_file = CountingWinRegistryFile()

        key_path_prefix = win_registry.GetRegistryFileMapping(registry_file)
        self.assertEqual(key_path_prefix, "")

        number_of_mappings = len(
            [
                mapping
                for mapping in win_registry._REGISTRY_FILE_MAPPINGS
                if mapping.unique_key_paths
            ]
        )
        self.assertEqual(registry_file.get_key_count, number_of_mappings)

    def testGetRegistryFileMappingOnUsrClassDat(self):
        """Tests the GetRegistryFileMapping function on a UsrClass.dat file."""
        test_path = self._GetTestFilePath(["UsrClass.dat"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )
        registry_file = win_registry._OpenFile(test_path)

        try:
            key_path_prefix = win_registry.GetRegistryFileMapping(registry_file)
            self.assertEqual(key_path_prefix, "HKEY_CURRENT_USER\\Software\\Classes")
        finally:
            registry_file.Close()

        # A UsrClass.dat containing both Vista+ and XP/2003 unique key paths
        # matches two mappings with the same prefix and must resolve cleanly.
        dual_usrclass = fake.FakeWinRegistryFile()
        dual_usrclass.AddKeyByPath(
            "\\Local Settings\\Software\\Microsoft\\Windows",
            fake.FakeWinRegistryKey("CurrentVersion"),
        )
        dual_usrclass.AddKeyByPath(
            "\\Software\\Microsoft\\Windows",
            fake.FakeWinRegistryKey("CurrentVersion"),
        )
        dual_usrclass.Open(None)

        key_path_prefix = win_registry.GetRegistryFileMapping(dual_usrclass)
        self.assertEqual(key_path_prefix, "HKEY_CURRENT_USER\\Software\\Classes")

    def testGetRegistryFileMappingOnWin9xFiles(self):
        """Tests GetRegistryFileMapping on SYSTEM.DAT and USER.DAT files."""
        system_dat_path = self._GetTestFilePath(["SYSTEM.DAT"])
        self._SkipIfPathNotExists(system_dat_path)

        user_dat_path = self._GetTestFilePath(["USER.DAT"])
        self._SkipIfPathNotExists(user_dat_path)

        win_registry = registry.WinRegistry()

        for file_path, expected_prefix in (
            (system_dat_path, "HKEY_LOCAL_MACHINE"),
            (user_dat_path, "HKEY_USERS"),
        ):
            registry_file = creg.CREGWinRegistryFile()
            with open(file_path, "rb") as file_object:
                registry_file.Open(file_object)
                try:
                    key_path_prefix = win_registry.GetRegistryFileMapping(registry_file)
                    self.assertEqual(key_path_prefix, expected_prefix)
                finally:
                    registry_file.Close()

    def testGetRegistryFileMappingEdgeCases(self):
        """Tests GetRegistryFileMapping with empty and ambiguous mappings."""

        class CustomMappingsWinRegistry(registry.WinRegistry):
            """Windows Registry with a mapping that has no unique key paths."""

            _REGISTRY_FILE_MAPPINGS = [
                registry.WinRegistryFileMapping("HKEY_TEST", "TEST", [])
            ] + registry.WinRegistry._REGISTRY_FILE_MAPPINGS

        win_registry = CustomMappingsWinRegistry()

        # File matching both SAM and Security mappings cannot be resolved.
        ambiguous_file = fake.FakeWinRegistryFile()
        ambiguous_file.AddKeyByPath(
            "\\SAM\\Domains\\Account", fake.FakeWinRegistryKey("Users")
        )
        ambiguous_file.AddKeyByPath("\\Policy", fake.FakeWinRegistryKey("PolAdtEv"))
        ambiguous_file.Open(None)

        with self.assertRaises(RuntimeError):
            win_registry.GetRegistryFileMapping(ambiguous_file)

    def testGetRootKey(self):
        """Tests the GetRootKey function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReader()
        )
        win_registry.OpenAndMapFile(test_path)

        root_key = win_registry.GetRootKey()
        self.assertIsNotNone(root_key)

        expected_subkey_names = [
            "HKEY_CLASSES_ROOT",
            "HKEY_CURRENT_CONFIG",
            "HKEY_CURRENT_USER",
            "HKEY_DYN_DATA",
            "HKEY_LOCAL_MACHINE",
            "HKEY_PERFORMANCE_DATA",
            "HKEY_USERS",
        ]

        subkey_names = sorted([subkey.name for subkey in root_key.GetSubkeys()])
        self.assertEqual(subkey_names, expected_subkey_names)

    def testGetRootKeyWithClassesRoot(self):
        """Tests the GetRootKey function with HKEY_CLASSES_ROOT."""
        win_registry = registry.WinRegistry(
            registry_file_reader=TestREGFWinRegistryFileReaderMapped()
        )

        root_key = win_registry.GetRootKey()
        self.assertIsNotNone(root_key)

        classes_root_key = root_key.GetSubkeyByName("HKEY_CLASSES_ROOT")
        self.assertIsNotNone(classes_root_key)
        self.assertEqual(classes_root_key.name, "HKEY_CLASSES_ROOT")
        self.assertEqual(classes_root_key.path, "HKEY_CLASSES_ROOT")

        registry_key = classes_root_key.GetSubkeyByName(".txt")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.txt")

    def testGetRootKeyWithClassesRootWithFakeFile(self):
        """Tests the GetRootKey function with HKEY_CLASSES_ROOT and a fake file."""
        win_registry = self._CreateFakeClassesRootRegistry()

        root_key = win_registry.GetRootKey()
        self.assertIsNotNone(root_key)

        classes_root_key = root_key.GetSubkeyByName("HKEY_CLASSES_ROOT")
        self.assertIsNotNone(classes_root_key)
        self.assertEqual(classes_root_key.name, "HKEY_CLASSES_ROOT")
        self.assertEqual(classes_root_key.path, "HKEY_CLASSES_ROOT")

        registry_key = classes_root_key.GetSubkeyByName(".txt")
        self.assertIsNotNone(registry_key)
        self.assertEqual(registry_key.path, "HKEY_CLASSES_ROOT\\.txt")

        # The resolved key is not wrapped in a second virtual key.
        self.assertIsInstance(classes_root_key._registry_key, fake.FakeWinRegistryKey)

        sub_registry_key = registry_key.GetSubkeyByName("ShellNew")
        self.assertIsNotNone(sub_registry_key)
        self.assertEqual(sub_registry_key.path, "HKEY_CLASSES_ROOT\\.txt\\ShellNew")

        # Walking HKEY_CLASSES_ROOT does not change the keys of the fake file.
        registry_key = win_registry.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt"
        )
        self.assertEqual(
            registry_key.path, "HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt"
        )

        sub_registry_key = registry_key.GetSubkeyByName("ShellNew")
        self.assertEqual(
            sub_registry_key.path,
            "HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt\\ShellNew",
        )

    def testGetRootKeyWithClassesRootMappedAfterwards(self):
        """Tests HKEY_CLASSES_ROOT if SOFTWARE is mapped after GetRootKey."""
        win_registry = registry.WinRegistry()

        root_key = win_registry.GetRootKey()
        classes_root_key = root_key.GetSubkeyByName("HKEY_CLASSES_ROOT")
        self.assertIsNotNone(classes_root_key)
        self.assertEqual(classes_root_key.number_of_subkeys, 0)

        win_registry.MapFile(
            "HKEY_LOCAL_MACHINE\\Software", self._CreateFakeSoftwareFile()
        )
        self.assertEqual(classes_root_key.number_of_subkeys, 1)
        self.assertEqual(classes_root_key.path, "HKEY_CLASSES_ROOT")

        # The resolved key is not wrapped in a second virtual key and the subkeys
        # are not kept.
        self.assertIsInstance(classes_root_key._registry_key, fake.FakeWinRegistryKey)

        self.assertEqual(
            [registry_key.path for registry_key in classes_root_key.RecurseKeys()],
            [
                "HKEY_CLASSES_ROOT",
                "HKEY_CLASSES_ROOT\\.txt",
                "HKEY_CLASSES_ROOT\\.txt\\ShellNew",
            ],
        )
        self.assertEqual(classes_root_key._subkeys, [])

    def testGetRootKeyWithSubkeyAddedBeforeMapping(self):
        """Tests that a subkey added before SOFTWARE is mapped is preserved."""
        win_registry = registry.WinRegistry()

        root_key = win_registry.GetRootKey()
        classes_root_key = root_key.GetSubkeyByName("HKEY_CLASSES_ROOT")
        classes_root_key.AddSubkey("Added", virtual.VirtualWinRegistryKey("Added"))

        win_registry.MapFile(
            "HKEY_LOCAL_MACHINE\\Software", self._CreateFakeSoftwareFile()
        )
        self.assertEqual(
            [registry_key.path for registry_key in classes_root_key.GetSubkeys()],
            ["HKEY_CLASSES_ROOT\\Added", "HKEY_CLASSES_ROOT\\.txt"],
        )

    def testFindOnClassesRootWithFakeFile(self):
        """Tests WinRegistrySearcher.Find on HKEY_CLASSES_ROOT with a fake file."""
        win_registry = self._CreateFakeClassesRootRegistry()

        find_specs = [
            registry_searcher.FindSpec(
                key_path="HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt"
            ),
            registry_searcher.FindSpec(key_path="HKEY_CLASSES_ROOT\\.txt"),
        ]

        searcher = registry_searcher.WinRegistrySearcher(win_registry)
        key_paths = sorted(searcher.Find(find_specs=find_specs))
        self.assertEqual(
            key_paths,
            [
                "HKEY_CLASSES_ROOT\\.txt",
                "HKEY_LOCAL_MACHINE\\Software\\Classes\\.txt",
            ],
        )

        for key_path in key_paths:
            registry_key = searcher.GetKeyByPath(key_path)
            self.assertIsNotNone(registry_key)
            self.assertEqual(registry_key.path, key_path)

    def _CreateFakeMergedClassesRootRegistry(self):
        """Creates a registry with both user and machine Software\\Classes files.

        Returns:
          WinRegistry: Windows Registry.
        """
        software_file = fake.FakeWinRegistryFile()
        software_file.AddKeyByPath(
            "\\Classes",
            fake.FakeWinRegistryKey(
                ".txt", values=[fake.FakeWinRegistryValue("MachineOnly", data=b"m")]
            ),
        )
        software_file.AddKeyByPath(
            "\\Classes\\.txt", fake.FakeWinRegistryKey("ShellNew")
        )
        software_file.AddKeyByPath(
            "\\Classes",
            fake.FakeWinRegistryKey(
                ".shared",
                values=[
                    fake.FakeWinRegistryValue(None, data=b"machine-default"),
                    fake.FakeWinRegistryValue("SharedVal", data=b"machine"),
                    fake.FakeWinRegistryValue("MachineVal", data=b"m"),
                ],
            ),
        )
        software_file.AddKeyByPath(
            "\\Classes\\.shared",
            fake.FakeWinRegistryKey(
                "Sub", values=[fake.FakeWinRegistryValue("K", data=b"machine")]
            ),
        )
        software_file.AddKeyByPath(
            "\\Classes\\.shared", fake.FakeWinRegistryKey("MachineSub")
        )
        software_file.Open(None)

        usrclass_file = fake.FakeWinRegistryFile()
        usrclass_file.AddKeyByPath(
            "\\",
            fake.FakeWinRegistryKey(
                ".user", values=[fake.FakeWinRegistryValue("UserOnly", data=b"u")]
            ),
        )
        usrclass_file.AddKeyByPath(
            "\\",
            fake.FakeWinRegistryKey(
                ".shared",
                values=[
                    fake.FakeWinRegistryValue(None, data=b"user-default"),
                    fake.FakeWinRegistryValue("sharedval", data=b"user"),
                    fake.FakeWinRegistryValue("UserVal", data=b"u"),
                ],
            ),
        )
        usrclass_file.AddKeyByPath(
            "\\.shared",
            fake.FakeWinRegistryKey(
                "sub", values=[fake.FakeWinRegistryValue("K", data=b"user")]
            ),
        )
        usrclass_file.AddKeyByPath("\\.shared", fake.FakeWinRegistryKey("UserSub"))
        usrclass_file.Open(None)

        win_registry = registry.WinRegistry()
        win_registry.MapFile("HKEY_LOCAL_MACHINE\\Software", software_file)
        win_registry.MapFile("HKEY_CURRENT_USER\\Software\\Classes", usrclass_file)
        return win_registry

    def testMergedClassesRootWithFakeFiles(self):
        """Tests the merged HKEY_CLASSES_ROOT view of user and machine classes."""
        win_registry = self._CreateFakeMergedClassesRootRegistry()

        classes_root = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT")
        self.assertIsInstance(classes_root, virtual.VirtualWinRegistryKey)
        self.assertEqual(classes_root.name, "HKEY_CLASSES_ROOT")
        self.assertEqual(classes_root.path, "HKEY_CLASSES_ROOT")
        self.assertEqual(classes_root.number_of_subkeys, 3)
        self.assertEqual(
            [subkey.path for subkey in classes_root.GetSubkeys()],
            [
                "HKEY_CLASSES_ROOT\\.user",
                "HKEY_CLASSES_ROOT\\.shared",
                "HKEY_CLASSES_ROOT\\.txt",
            ],
        )

        # User-only and machine-only keys resolve directly.
        user_only = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.user")
        self.assertEqual(user_only.path, "HKEY_CLASSES_ROOT\\.user")
        self.assertEqual(user_only.GetValueByName("UserOnly").data, b"u")

        machine_only = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.txt")
        self.assertEqual(machine_only.path, "HKEY_CLASSES_ROOT\\.txt")
        self.assertEqual(machine_only.GetValueByName("MachineOnly").data, b"m")

        # Overlapping key merges values and subkeys with per-user precedence.
        shared_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.shared")
        self.assertEqual(shared_key.path, "HKEY_CLASSES_ROOT\\.shared")
        self.assertEqual(shared_key.number_of_values, 4)
        self.assertEqual(shared_key.GetValueByName("").data, b"user-default")
        self.assertEqual(shared_key.GetValueByName("SharedVal").data, b"user")
        self.assertEqual(shared_key.GetValueByName("UserVal").data, b"u")
        self.assertEqual(shared_key.GetValueByName("MachineVal").data, b"m")

        self.assertEqual(shared_key.number_of_subkeys, 3)
        self.assertEqual(
            [subkey.path for subkey in shared_key.GetSubkeys()],
            [
                "HKEY_CLASSES_ROOT\\.shared\\sub",
                "HKEY_CLASSES_ROOT\\.shared\\UserSub",
                "HKEY_CLASSES_ROOT\\.shared\\MachineSub",
            ],
        )

        # Recursive merging of nested overlapping subkey.
        nested_sub = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.shared\\Sub")
        self.assertEqual(nested_sub.GetValueByName("K").data, b"user")

        # Full tree recursion yields each merged key once under HKEY_CLASSES_ROOT.
        self.assertEqual(
            [key.path for key in classes_root.RecurseKeys()],
            [
                "HKEY_CLASSES_ROOT",
                "HKEY_CLASSES_ROOT\\.user",
                "HKEY_CLASSES_ROOT\\.shared",
                "HKEY_CLASSES_ROOT\\.shared\\sub",
                "HKEY_CLASSES_ROOT\\.shared\\UserSub",
                "HKEY_CLASSES_ROOT\\.shared\\MachineSub",
                "HKEY_CLASSES_ROOT\\.txt",
                "HKEY_CLASSES_ROOT\\.txt\\ShellNew",
            ],
        )

        # Searcher finds user-only, machine-only and merged keys without duplicates.
        searcher = registry_searcher.WinRegistrySearcher(win_registry)
        find_spec = registry_searcher.FindSpec(key_path_glob="HKEY_CLASSES_ROOT\\*")
        self.assertEqual(
            sorted(searcher.Find(find_specs=[find_spec])),
            [
                "HKEY_CLASSES_ROOT\\.shared",
                "HKEY_CLASSES_ROOT\\.txt",
                "HKEY_CLASSES_ROOT\\.user",
            ],
        )

        # Underlying machine and user keys keep their original paths and values.
        machine_shared = win_registry.GetKeyByPath(
            "HKEY_LOCAL_MACHINE\\Software\\Classes\\.shared"
        )
        self.assertEqual(
            machine_shared.path, "HKEY_LOCAL_MACHINE\\Software\\Classes\\.shared"
        )
        self.assertEqual(machine_shared.GetValueByName("SharedVal").data, b"machine")

        user_shared = win_registry.GetKeyByPath(
            "HKEY_CURRENT_USER\\Software\\Classes\\.shared"
        )
        self.assertEqual(
            user_shared.path, "HKEY_CURRENT_USER\\Software\\Classes\\.shared"
        )
        self.assertEqual(user_shared.GetValueByName("SharedVal").data, b"user")

    def testClassesRootWithOnlyUserClasses(self):
        """Tests HKEY_CLASSES_ROOT when only user Software\\Classes exists."""
        usrclass_file = fake.FakeWinRegistryFile()
        usrclass_file.AddKeyByPath("\\", fake.FakeWinRegistryKey(".user"))
        usrclass_file.Open(None)

        win_registry = registry.WinRegistry()
        win_registry.MapFile("HKEY_CURRENT_USER\\Software\\Classes", usrclass_file)

        classes_root = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT")
        self.assertIsNotNone(classes_root)
        self.assertEqual(classes_root.path, "HKEY_CLASSES_ROOT")
        self.assertEqual(classes_root.number_of_subkeys, 1)

        user_key = win_registry.GetKeyByPath("HKEY_CLASSES_ROOT\\.user")
        self.assertIsNotNone(user_key)
        self.assertEqual(user_key.path, "HKEY_CLASSES_ROOT\\.user")

    def testGetRootKeyWithMergedClassesRootMappedAfterwards(self):
        """Tests merged HKEY_CLASSES_ROOT when hives are mapped after GetRootKey."""
        win_registry = registry.WinRegistry()
        root_key = win_registry.GetRootKey()
        classes_root = root_key.GetSubkeyByName("HKEY_CLASSES_ROOT")
        self.assertEqual(classes_root.number_of_subkeys, 0)

        software_file = self._CreateFakeSoftwareFile()
        usrclass_file = fake.FakeWinRegistryFile()
        usrclass_file.AddKeyByPath("\\", fake.FakeWinRegistryKey(".user"))
        usrclass_file.Open(None)

        win_registry.MapFile("HKEY_LOCAL_MACHINE\\Software", software_file)
        win_registry.MapFile("HKEY_CURRENT_USER\\Software\\Classes", usrclass_file)

        self.assertEqual(classes_root.number_of_subkeys, 2)
        self.assertIsInstance(classes_root._registry_key, virtual.MergedWinRegistryKey)
        self.assertEqual(
            [subkey.path for subkey in classes_root.GetSubkeys()],
            ["HKEY_CLASSES_ROOT\\.user", "HKEY_CLASSES_ROOT\\.txt"],
        )

    def testGetRootKeyCachedAndInvalidatedByMapping(self):
        """Tests GetRootKey caching, Win9x mapping, and invalidation on MapFile."""
        system_dat_path = self._GetTestFilePath(["SYSTEM.DAT"])
        self._SkipIfPathNotExists(system_dat_path)

        # Calling GetRootKey twice while holding the reference returns the
        # cached root key.
        win_registry = registry.WinRegistry()
        root_key = win_registry.GetRootKey()
        self.assertIs(win_registry.GetRootKey(), root_key)

        # Mapping SOFTWARE then UsrClass.dat invalidates the cached root key so
        # GetRootKey() reflects the merged HKEY_CLASSES_ROOT.
        software_file = self._CreateFakeSoftwareFile()
        win_registry.MapFile("HKEY_LOCAL_MACHINE\\Software", software_file)

        root_key_after_software = win_registry.GetRootKey()
        self.assertIsNot(root_key_after_software, root_key)
        classes_root = root_key_after_software.GetSubkeyByName("HKEY_CLASSES_ROOT")
        self.assertEqual(
            [subkey.name for subkey in classes_root.GetSubkeys()], [".txt"]
        )

        usrclass_file = fake.FakeWinRegistryFile()
        usrclass_file.AddKeyByPath("\\", fake.FakeWinRegistryKey(".user"))
        usrclass_file.Open(None)
        win_registry.MapFile("HKEY_CURRENT_USER\\Software\\Classes", usrclass_file)

        root_key_after_usrclass = win_registry.GetRootKey()
        self.assertIsNot(root_key_after_usrclass, root_key_after_software)
        classes_root = root_key_after_usrclass.GetSubkeyByName("HKEY_CLASSES_ROOT")
        self.assertEqual(
            [subkey.name for subkey in classes_root.GetSubkeys()], [".user", ".txt"]
        )

        # Mapping SYSTEM.DAT directly onto HKEY_LOCAL_MACHINE before GetRootKey
        # populates HKEY_LOCAL_MACHINE directly without placeholder subkeys.
        win_registry_before = registry.WinRegistry()
        creg_file_before = creg.CREGWinRegistryFile()
        with open(system_dat_path, "rb") as file_object:
            creg_file_before.Open(file_object)
            win_registry_before.MapFile("HKEY_LOCAL_MACHINE", creg_file_before)
            hklm_key = win_registry_before.GetRootKey().GetSubkeyByName(
                "HKEY_LOCAL_MACHINE"
            )
            self.assertIsInstance(hklm_key, creg.CREGWinRegistryKey)
            win_registry_before.Close()

        # Mapping SYSTEM.DAT after GetRootKey must replace unresolved
        # placeholder subkeys under HKEY_LOCAL_MACHINE without KeyError.
        win_registry_after = registry.WinRegistry()
        hklm_virtual = win_registry_after.GetRootKey().GetSubkeyByName(
            "HKEY_LOCAL_MACHINE"
        )
        creg_file_after = creg.CREGWinRegistryFile()
        with open(system_dat_path, "rb") as file_object:
            creg_file_after.Open(file_object)
            win_registry_after.MapFile("HKEY_LOCAL_MACHINE", creg_file_after)
            subkey_names = {subkey.name.upper() for subkey in hklm_virtual.GetSubkeys()}
            self.assertIn("SOFTWARE", subkey_names)
            self.assertIn("SYSTEM", subkey_names)
            self.assertIn("CONFIG", subkey_names)
            win_registry_after.Close()

    def testGetRootKeyDoesNotCreateReferenceCycle(self):
        """Tests that GetRootKey does not keep WinRegistry alive via a cycle."""
        win_registry = registry.WinRegistry()
        registry_ref = weakref.ref(win_registry)

        root_key = win_registry.GetRootKey()
        self.assertIsNotNone(root_key)
        del root_key
        del win_registry

        self.assertIsNone(registry_ref())

    def testClose(self):
        """Tests the Close function."""
        win_registry = registry.WinRegistry()
        counting_file = CountingWinRegistryFile()
        user_file = CountingWinRegistryFile()
        win_registry._registry_files["HKEY_LOCAL_MACHINE\\SYSTEM"] = counting_file
        win_registry._registry_files["HKEY_LOCAL_MACHINE\\EMPTY"] = None
        win_registry._user_registry_files["C:\\USERS\\TEST\\NTUSER.DAT"] = user_file

        mapped_version = win_registry._mapped_version
        win_registry.Close()
        self.assertEqual(counting_file.close_count, 1)
        self.assertEqual(user_file.close_count, 1)
        self.assertEqual(win_registry._registry_files, {})
        self.assertEqual(win_registry._user_registry_files, {})
        self.assertEqual(win_registry._mapped_version, mapped_version + 1)

        # Calling Close a second time does not re-close already closed files.
        win_registry.Close()
        self.assertEqual(counting_file.close_count, 1)
        self.assertEqual(user_file.close_count, 1)

    def testOpenAndMapFileMissingFile(self):
        """Tests OpenAndMapFile when the file cannot be opened."""
        win_registry = registry.WinRegistry()
        win_registry.OpenAndMapFile("missing.dat")
        self.assertEqual(win_registry._registry_files, {})

    def testOpenAndMapFileClosesOnMappingError(self):
        """Tests OpenAndMapFile closes the file if mapping resolution fails."""

        class AmbiguousFile(fake.FakeWinRegistryFile):
            """Fake file matching both SAM and Security that counts Close."""

            def __init__(self):
                """Initializes the ambiguous fake file."""
                super().__init__()
                self.close_count = 0
                self.AddKeyByPath(
                    "\\SAM\\Domains\\Account", fake.FakeWinRegistryKey("Users")
                )
                self.AddKeyByPath("\\Policy", fake.FakeWinRegistryKey("PolAdtEv"))

            def Close(self):
                """Closes the file and counts the call."""
                self.close_count += 1
                super().Close()

        ambiguous_file = AmbiguousFile()

        class AmbiguousFileReader(interface.WinRegistryFileReader):
            """File reader returning the ambiguous file."""

            def Open(self, path, ascii_codepage="cp1252"):
                """Returns the ambiguous file."""
                return ambiguous_file

        win_registry = registry.WinRegistry(registry_file_reader=AmbiguousFileReader())
        with self.assertRaises(RuntimeError):
            win_registry.OpenAndMapFile("ambiguous.dat")

        self.assertEqual(ambiguous_file.close_count, 1)
        self.assertEqual(win_registry._registry_files, {})

    def testAttachUserSoftwareClassesKeyWithoutRootKey(self):
        """Tests _AttachUserSoftwareClassesKey when UsrClass has no root key."""
        ntuser_test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_test_path)

        ntuser_file = regf.REGFWinRegistryFile()
        empty_usrclass = fake.FakeWinRegistryFile()
        with open(ntuser_test_path, "rb") as file_object:
            ntuser_file.Open(file_object)
            try:
                registry.WinRegistry._AttachUserSoftwareClassesKey(
                    ntuser_file, empty_usrclass
                )
                self.assertFalse(ntuser_file._emulate_virtual_keys)
            finally:
                ntuser_file.Close()

    def testMapFile(self):
        """Tests the MapFile function."""
        test_path = self._GetTestFilePath(["SYSTEM"])
        self._SkipIfPathNotExists(test_path)

        file_reader = TestREGFWinRegistryFileReader()
        win_registry = registry.WinRegistry(registry_file_reader=file_reader)

        registry_file = win_registry._OpenFile(test_path)

        win_registry = registry.WinRegistry()
        key_path_prefix = win_registry.GetRegistryFileMapping(registry_file)
        win_registry.MapFile(key_path_prefix, registry_file)

        # Remapping the same SYSTEM file must succeed without ValueError.
        win_registry.MapFile(key_path_prefix, registry_file)
        self.assertIsNotNone(
            win_registry.GetKeyByPath("HKEY_LOCAL_MACHINE\\System\\CurrentControlSet")
        )
        win_registry.Close()

        # Remapping a prefix closes the previously mapped file.
        first_file = CountingWinRegistryFile()
        second_file = CountingWinRegistryFile()

        remap_registry = registry.WinRegistry()
        remap_registry.MapFile("HKEY_USERS", first_file)
        remap_registry.MapFile("HKEY_USERS", second_file)
        self.assertEqual(first_file.close_count, 1)
        self.assertEqual(second_file.close_count, 0)

    def testMapFileWithUserSoftwareClassesVirtualKey(self):
        """Tests MapFile adds \\Software\\Classes virtual key in either order."""
        ntuser_test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(ntuser_test_path)

        usrclass_test_path = self._GetTestFilePath(["UsrClass.dat"])
        self._SkipIfPathNotExists(usrclass_test_path)

        for map_ntuser_first in (False, True):
            ntuser_file = regf.REGFWinRegistryFile()
            usrclass_file = regf.REGFWinRegistryFile()

            with (
                open(ntuser_test_path, "rb") as ntuser_file_object,
                open(usrclass_test_path, "rb") as usrclass_file_object,
            ):
                ntuser_file.Open(ntuser_file_object)
                usrclass_file.Open(usrclass_file_object)

                win_registry = registry.WinRegistry()
                if map_ntuser_first:
                    win_registry.MapFile("HKEY_CURRENT_USER", ntuser_file)
                    win_registry.MapFile(
                        "HKEY_CURRENT_USER\\Software\\Classes", usrclass_file
                    )
                else:
                    win_registry.MapFile(
                        "HKEY_CURRENT_USER\\Software\\Classes", usrclass_file
                    )
                    win_registry.MapFile("HKEY_CURRENT_USER", ntuser_file)

                classes_key = ntuser_file.GetKeyByPath("\\Software\\Classes")
                self.assertIsNotNone(classes_key)
                self.assertEqual(classes_key.name, "Classes")

                # GetSubkeyByPath from NTUSER.DAT's root must also traverse
                # into the attached virtual \\Software\\Classes key.
                ntuser_root = ntuser_file.GetRootKey()
                via_subkey_path = ntuser_root.GetSubkeyByPath("Software\\Classes")
                self.assertIsNotNone(via_subkey_path)
                self.assertEqual(
                    via_subkey_path.path, "HKEY_CURRENT_USER\\Software\\Classes"
                )
                divx_key = ntuser_root.GetSubkeyByPath("Software\\Classes\\.divx")
                self.assertIsNotNone(divx_key)
                self.assertEqual(
                    divx_key.path, "HKEY_CURRENT_USER\\Software\\Classes\\.divx"
                )

                # Searching from the Registry root must traverse \\Software\\Classes.
                searcher = registry_searcher.WinRegistrySearcher(win_registry)
                find_spec = registry_searcher.FindSpec(
                    key_path="HKEY_CURRENT_USER\\Software\\Classes"
                )
                found_paths = list(searcher.Find(find_specs=[find_spec]))
                self.assertEqual(found_paths, ["HKEY_CURRENT_USER\\Software\\Classes"])

                # Remapping UsrClass.dat while NTUSER.DAT stays mapped must
                # replace the virtual key cleanly without raising ValueError.
                usrclass_file2 = regf.REGFWinRegistryFile()
                with open(usrclass_test_path, "rb") as usrclass_file_object2:
                    usrclass_file2.Open(usrclass_file_object2)
                    win_registry.MapFile(
                        "HKEY_CURRENT_USER\\Software\\Classes", usrclass_file2
                    )
                    classes_key = ntuser_file.GetKeyByPath("\\Software\\Classes")
                    self.assertIsNotNone(classes_key)
                    self.assertEqual(classes_key.name, "Classes")
                    win_registry.Close()

    def testMapUserFile(self):
        """Tests the MapUserFile function."""
        test_path = self._GetTestFilePath(["NTUSER.DAT"])
        self._SkipIfPathNotExists(test_path)

        file_reader = TestREGFWinRegistryFileReader()
        win_registry = registry.WinRegistry(registry_file_reader=file_reader)

        registry_file = win_registry._OpenFile(test_path)

        win_registry = registry.WinRegistry()
        profile_path = "%SystemRoot%\\System32\\config\\systemprofile"
        win_registry.MapUserFile(profile_path, registry_file)
        win_registry.Close()

        # Remapping a user profile path closes the previously mapped file.
        first_file = CountingWinRegistryFile()
        second_file = CountingWinRegistryFile()
        remap_registry = registry.WinRegistry()
        remap_registry.MapUserFile(profile_path, first_file)
        remap_registry.MapUserFile(profile_path, second_file)
        self.assertEqual(first_file.close_count, 1)
        self.assertEqual(second_file.close_count, 0)

    def testSplitKeyPath(self):
        """Tests the SplitKeyPath function."""
        win_registry = registry.WinRegistry()

        path_segments = win_registry.SplitKeyPath(
            "HKEY_LOCAL_MACHINE\\System\\ControlSet001"
        )
        self.assertEqual(
            path_segments, ["HKEY_LOCAL_MACHINE", "System", "ControlSet001"]
        )


if __name__ == "__main__":
    unittest.main()
