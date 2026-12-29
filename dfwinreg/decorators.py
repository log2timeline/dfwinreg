"""Function decorators."""

import functools
import warnings


def deprecated(function):  # pylint: disable=invalid-name
    """Decorator to mark functions or methods as deprecated."""

    @functools.wraps(function)
    def IssueDeprecationWarning(*args, **kwargs):
        """Issue a deprecation warning."""
        warnings.warn(
            f"Call to deprecated function: {function.__name__:s}.",
            category=DeprecationWarning,
            stacklevel=2,
        )

        return function(*args, **kwargs)

    return IssueDeprecationWarning
