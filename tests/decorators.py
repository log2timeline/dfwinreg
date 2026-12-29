#!/usr/bin/env python3
"""Tests for the decorators."""

import inspect
import unittest
import warnings

from dfwinreg import decorators

from tests import test_lib


class TestClass:
    """Class for testing deprecated decorator."""

    @decorators.deprecated
    def DeprecatedMethod(self):
        """Deprecated test method."""
        return "deprecated_result"

    def Method(self):
        """Test method."""
        return "result"


class DeprecatedTest(test_lib.BaseTestCase):
    """Tests for the deprecated decorator."""

    def testDeprecated(self):
        """Tests the deprecated decorator."""
        test_object = TestClass()

        result = test_object.Method()
        self.assertEqual(result, "result")

        with warnings.catch_warnings(record=True) as warning:
            warnings.simplefilter("always", DeprecationWarning)

            result = test_object.DeprecatedMethod()

            self.assertEqual(result, "deprecated_result")
            self.assertEqual(len(warning), 1)
            self.assertIn("DeprecatedMethod", str(warning[0].message))

        # Calling a deprecated method must not override an ignore filter.
        with warnings.catch_warnings(record=True) as warning:
            warnings.simplefilter("ignore", DeprecationWarning)

            result = test_object.DeprecatedMethod()

            self.assertEqual(result, "deprecated_result")
            self.assertEqual(len(warning), 0)

        # functools.wraps preserves metadata and signature.
        self.assertEqual(TestClass.DeprecatedMethod.__name__, "DeprecatedMethod")
        self.assertEqual(TestClass.DeprecatedMethod.__doc__, "Deprecated test method.")
        self.assertTrue(hasattr(TestClass.DeprecatedMethod, "__wrapped__"))
        self.assertEqual(
            list(inspect.signature(test_object.DeprecatedMethod).parameters), []
        )


if __name__ == "__main__":
    unittest.main()
