"""
File filtering utilities for scanning.
"""
import mimetypes
from pathlib import Path


# Common binary file extensions
BINARY_EXTENSIONS = {
    '.exe', '.dll', '.so', '.dylib', '.bin', '.o', '.a',
    '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.ico', '.svg',
    '.pdf', '.zip', '.tar', '.gz', '.rar', '.7z',
    '.mp3', '.mp4', '.avi', '.mov', '.wmv',
    '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'
}

# Ignored directories
IGNORED_DIRS = {
    '.git', '.svn', '.hg', '.bzr',
    '__pycache__', 'node_modules', '.venv', 'venv', 'env',
    '.idea', '.vscode', '.vs', '.eclipse',
    'build', 'dist', 'target', 'bin', 'obj',
    '.pytest_cache', '.mypy_cache', '.tox',
    # ML model directories — contain binary weights, not source code
    'models',
}

# Path segments that identify test / fixture / vendor code.
# Scanners MAY use this to skip files that are unlikely to be production code.
# NOTE: These are NOT enforced globally — each scanner decides whether to use them.
TEST_PATH_SEGMENTS = {
    'test', 'tests', '__tests__', 'spec', 'specs',
    'fixtures', 'fixture', 'mocks', 'mock',
    'examples', 'example', 'samples', 'sample',
    'demo', 'demos',
    'vendor', 'vendors', 'third_party', 'third-party',
    'generated', 'gen', 'auto_generated',
}

# Ignored files
IGNORED_FILES = {
    '.DS_Store', 'Thumbs.db', '.gitignore', '.gitattributes',
    # Lock / manifest files — auto-generated, contain base64 hashes that
    # accidentally match cipher names (RC2, DES, RC4) and secret patterns.
    'package-lock.json', 'yarn.lock', 'npm-shrinkwrap.json', 'shrinkwrap.json',
    'package-lock.v2.json', 'pnpm-lock.yaml',
    'Pipfile.lock', 'pipfile.lock', 'poetry.lock',
    'Gemfile.lock', 'gemfile.lock', 'composer.lock',
    'Cargo.lock', 'cargo.lock', 'pubspec.lock', 'go.sum',
}

# Allowed extensions by language
LANGUAGE_EXTENSIONS = {
    'python': {'.py', '.pyw', '.pyx'},
    'javascript': {'.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'},
    'java': {'.java', '.jsp', '.jspx'},
    'config': {'.json', '.yaml', '.yml', '.toml', '.ini', '.conf', '.env'}
}


def is_binary_file(file_path: Path) -> bool:
    """
    Check if a file is binary.
    
    Args:
        file_path: Path to file
    
    Returns:
        True if file appears to be binary
    """
    # Check extension first — never classify known source/config files as binary
    KNOWN_TEXT_EXTENSIONS = {
        '.py', '.pyw', '.pyx', '.pyi',
        '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts',
        '.java', '.jsp', '.jspx', '.kt', '.kts',
        '.go', '.rb', '.php', '.c', '.cpp', '.h', '.hpp', '.cs',
        '.rs', '.swift', '.scala', '.groovy',
        '.sh', '.bash', '.zsh', '.fish', '.bat', '.cmd', '.ps1',
        '.json', '.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg',
        '.xml', '.html', '.htm', '.css', '.scss', '.sass', '.less',
        '.md', '.txt', '.csv', '.tsv', '.rst', '.tex',
        '.env', '.gitignore', '.dockerignore', '.editorconfig',
        '.sql', '.graphql', '.gql', '.proto',
        '.tf', '.hcl',  # Terraform/HCL
        '.vue', '.svelte',  # Frontend frameworks
        'Dockerfile', 'Makefile', 'Vagrantfile', 'Gemfile',
    }
    
    if file_path.suffix.lower() in KNOWN_TEXT_EXTENSIONS:
        return False
    
    # Also check for extensionless known text files
    if file_path.name in {'Dockerfile', 'Makefile', 'Vagrantfile', 'Gemfile', 'Rakefile', 'Procfile'}:
        return False
    
    # Check against known binary extensions
    if file_path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    
    # For unknown extensions, check MIME type
    mime_type, _ = mimetypes.guess_type(str(file_path))
    if mime_type and not mime_type.startswith('text') and mime_type != 'application/json':
        return True
    
    # Try reading first bytes for truly unknown files
    try:
        with open(file_path, 'rb') as f:
            chunk = f.read(512)
            # Check for null bytes (common in binary files)
            if b'\x00' in chunk:
                return True
            # Check for high percentage of non-text characters
            text_chars = sum(1 for b in chunk if 32 <= b < 127 or b in (9, 10, 13))
            if len(chunk) > 0 and text_chars / len(chunk) < 0.7:
                return True
    except (IOError, PermissionError):
        return True
    
    return False


def is_ignored_file(file_name: str) -> bool:
    """
    Check if a file or directory should be ignored.
    
    Args:
        file_name: Name of file or directory
    
    Returns:
        True if file should be ignored
    """
    return file_name in IGNORED_FILES or file_name in IGNORED_DIRS


def get_allowed_extensions(languages: list) -> set:
    """
    Get allowed file extensions for given languages.
    
    Args:
        languages: List of language names
    
    Returns:
        Set of allowed file extensions
    """
    extensions = set()
    
    for lang in languages:
        if lang.lower() in LANGUAGE_EXTENSIONS:
            extensions.update(LANGUAGE_EXTENSIONS[lang.lower()])
    
    # Always include config files
    extensions.update(LANGUAGE_EXTENSIONS['config'])
    
    return extensions

