class FileMissingError(Exception):
    """Raised when a requested file does not exist."""


class EmptyFileError(Exception):
    """Raised when an uploaded or processed file is empty."""


class UnsupportedExtensionError(Exception):
    """Raised when a file uses an unsupported extension."""


class FileTooLargeError(Exception):
    """Raised when a file exceeds the allowed size limit."""


class FileSaveError(Exception):
    """Raised when a file cannot be saved successfully."""


class FileDeleteError(Exception):
    """Raised when a file cannot be deleted successfully."""
