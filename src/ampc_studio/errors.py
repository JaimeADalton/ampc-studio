"""Expected, user-facing application errors shared across all components."""
class AMPCError(Exception):
    """Controlled error safe to display without secret diagnostics."""
class FormatError(AMPCError):
    """Malformed or unsupported container."""
class AuthenticationError(AMPCError):
    """Wrong password or failed authentication."""
class ResourceLimitError(AMPCError):
    """An explicit resource budget was exceeded."""
class ValidationError(AMPCError):
    """Invalid application input."""
class CancelledError(AMPCError):
    """Cancelled before publication."""
class OutputExistsError(AMPCError):
    """Destination exists without permission to replace it."""

class UnsafeDirectoryError(ValidationError):
    """Destination cannot be protected against other local users."""
