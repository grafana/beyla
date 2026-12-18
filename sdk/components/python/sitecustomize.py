#!/usr/bin/env python
"""
Check for dependency conflicts in the current Python environment.
Reads a list of package dependencies and validates against installed versions.

Compatible with Python 2.7+ and Python 3, but requires Python >= 3.9 to run.
"""

from __future__ import print_function
import os
import sys
import re

_LOG_LEVELS = {
    'debug': 10,
    'info': 20,
    'warn': 30,
    'warning': 30,
    'error': 40,
    'none': 100,
    'off': 100,
}
_DEFAULT_LOG_LEVEL = _LOG_LEVELS['info']

verbose = os.environ.get('OTEL_INJECTOR_LOG_LEVEL') == 'debug'


def _current_log_level():
    raw = os.environ.get('OTEL_INJECTOR_LOG_LEVEL')
    if not raw:
        return _DEFAULT_LOG_LEVEL
    return _LOG_LEVELS.get(raw.strip().lower(), _DEFAULT_LOG_LEVEL)


def _should_log(level):
    return _LOG_LEVELS[level] >= _current_log_level()


def _log(level, message=''):
    if _should_log(level):
        print(message, file=sys.stderr)

def parse_dependency_line(line):
    """
    Parse a dependency line like 'opentelemetry-api ~=1.11'
    
    Args:
        line: String containing package name and version spec
        
    Returns:
        Tuple of (package_name, version_spec) or None if invalid
    """
    line = line.strip()
    if not line:
        return None
    
    # Match package name followed by version specifier
    # Package names can contain letters, numbers, hyphens, underscores, dots
    match = re.match(r'^([a-zA-Z0-9_.-]+)\s+(.+)$', line)
    if match:
        package_name = match.group(1)
        version_spec = match.group(2)
        return (package_name, version_spec)
    
    return None


def normalize_package_name(name):
    """
    Normalize package name according to PEP 503.
    Convert to lowercase and replace underscores/hyphens with hyphens.
    """
    return re.sub(r'[-_.]+', '-', name).lower()


def check_package_version(package_name, version_spec):
    """
    Check if an installed package version satisfies the version specification.
    
    Args:
        package_name: Name of the package to check
        version_spec: Version specification (e.g., '~=1.11', '>=2.0', '==1.39.1')
        
    Returns:
        Tuple of (is_installed, is_compatible, installed_version, error_message)
    """
    # Now we can safely import Python 3.9+ features
    try:
        from importlib.metadata import version, PackageNotFoundError
        from packaging.specifiers import SpecifierSet, InvalidSpecifier
        from packaging.version import Version, InvalidVersion
    except Exception as e:
        return (False, False, None, "Error checking package: {}".format(str(e)))

    try:
        # Try to get the installed version
        # Try both the original name and normalized name
        installed_version_str = None
        try:
            installed_version_str = version(package_name)
        except PackageNotFoundError:
            # Try normalized name
            normalized = normalize_package_name(package_name)
            try:
                installed_version_str = version(normalized)
            except PackageNotFoundError:
                return (False, False, None, "Package not installed")
        
        # Parse the installed version
        try:
            installed_version = Version(installed_version_str)
        except InvalidVersion as e:
            return (True, False, installed_version_str, 
                    "Invalid version format: {}".format(str(e)))
        
        # Parse and check the version specification
        try:
            spec = SpecifierSet(version_spec)
            is_compatible = installed_version in spec
            
            if is_compatible:
                return (True, True, installed_version_str, None)
            else:
                return (True, False, installed_version_str,
                        "Version {} does not satisfy requirement {}".format(
                            installed_version_str, version_spec))
        except InvalidSpecifier as e:
            return (True, False, installed_version_str,
                    "Invalid version specifier '{}': {}".format(version_spec, str(e)))
    
    except Exception as e:
        return (False, False, None, "Error checking package: {}".format(str(e)))

def check_package_versions(package_name):
    """
    Check all installed versions of a specific package. Unused for now if we need to find
    that existing OTel exporter can create a conflict. Can be used as:

    versions = check_package_versions('opentelemetry-api')
    if len(versions) > 1:
        print(f"Multiple versions found: {versions}")
    """
    from importlib.metadata import distributions

    versions = []
    for dist in distributions():
        if dist.name.lower() == package_name.lower():
            versions.append((dist.version, dist.locate_file('').parent))
    
    return versions

def check_all_dependencies(lines):
    """
    Check all dependencies from input lines.
    
    Args:
        lines: List of strings containing dependency specifications
        
    Returns:
        Tuple of (total, not_installed, conflicts, compatible, errors)
    """
    # Track results
    total = 0
    not_installed = []
    conflicts = []
    compatible = []
    errors = []
    
    # Check each dependency
    for line in lines:
        parsed = parse_dependency_line(line)
        if not parsed:
            continue
        
        package_name, version_spec = parsed
        total += 1
        
        # Ignore our version of pip
        if package_name == 'pip':
            continue

        is_installed, is_compatible, installed_ver, error_msg = check_package_version(
            package_name, version_spec
        )
        
        if not is_installed:
            not_installed.append((package_name, version_spec, error_msg))
        elif not is_compatible:
            conflicts.append((package_name, version_spec, installed_ver, error_msg))
        elif error_msg:
            errors.append((package_name, version_spec, installed_ver, error_msg))
        else:
            compatible.append((package_name, version_spec, installed_ver))
    
    return (total, not_installed, conflicts, compatible, errors)

def safe_remove_from_path(p):
    try:
        sys.path.remove(p)
    except ValueError:
        pass

def initialize_auto_instrumentation(auto_instrumentation):
    """Initialize OpenTelemetry with optional Beyla service metadata detection."""
    try:
        from _beyla_otel.resource import initialize_with_resource_detection
    except Exception as e:
        _log('error', "Error loading Python service metadata detector: {}".format(e))
        auto_instrumentation.initialize()
        return
    initialize_with_resource_detection(auto_instrumentation.initialize)

def verify_and_load():
    """Function to check dependency conflicts."""
    current_pkg_dir = os.path.dirname(__file__)
    input_file = os.path.join(current_pkg_dir, 'all-deps.txt')
        
    try:
        with open(input_file, 'r') as f:
            lines = f.readlines()
    except IOError as e:
        _log('error', "Error reading file: {}".format(e))
        safe_remove_from_path(current_pkg_dir)
        return
    
    # Put ourselves last on the path to allow application 
    # dependencies to win even if we are compatible
    safe_remove_from_path(current_pkg_dir)
    sys.path.append(current_pkg_dir)

    # Check all dependencies
    total, not_installed, conflicts, compatible, errors = check_all_dependencies(lines)
    
    # Print results
    if _should_log('debug'):
        _log('debug', "=" * 70)
        _log('debug', "Dependency Conflict Check Report")
        _log('debug', "=" * 70)
        _log('debug', "Python version: {}.{}.{}".format(
            sys.version_info.major,
            sys.version_info.minor,
            sys.version_info.micro
        ))
        _log('debug', "Total dependencies checked: {}".format(total))
        _log('debug')
    
        # Show conflicts
        if conflicts:
            _log('debug', "CONFLICTS FOUND ({})".format(len(conflicts)))
            _log('debug', "-" * 70)
            for pkg, spec, installed, msg in conflicts:
                _log('debug', "  {} {}".format(pkg, spec))
                _log('debug', "    Installed: {}".format(installed))
                _log('debug', "    Issue: {}".format(msg))
                _log('debug')
        else:
            _log('debug', "No conflicts found!")
            _log('debug')
    
        # Show not installed packages
        if not_installed:
            _log('debug', "NOT INSTALLED ({})".format(len(not_installed)))
            _log('debug', "-" * 70)
            for pkg, spec, msg in not_installed:
                _log('debug', "  {} {} - {}".format(pkg, spec, msg))
            _log('debug')
        
        # Show errors
        if errors:
            _log('debug', "ERRORS ({})".format(len(errors)))
            _log('debug', "-" * 70)
            for pkg, spec, installed, msg in errors:
                _log('debug', "  {} {} (installed: {})".format(pkg, spec, installed))
                _log('debug', "    Error: {}".format(msg))
                _log('debug')
    
        # Show compatible packages
        if compatible:
            _log('debug', "COMPATIBLE ({})".format(len(compatible)))
            _log('debug', "-" * 70)
            for pkg, spec, installed in compatible:
                _log('debug', "  {} {} (installed: {})".format(pkg, spec, installed))
            _log('debug')
    
        # Summary
        _log('debug', "=" * 70)
        _log('debug', "Summary:")
        _log('debug', "  Compatible: {}".format(len(compatible)))
        _log('debug', "  Conflicts: {}".format(len(conflicts)))
        _log('debug', "  Not installed: {}".format(len(not_installed)))
        _log('debug', "  Errors: {}".format(len(errors)))
        _log('debug', "=" * 70)
    
    # Exit with error code if conflicts found
    if not conflicts and not errors:
        try:
            _log('info', "Importing and initializing OpenTelemetry Python auto-instrumentation")
            from opentelemetry.instrumentation import auto_instrumentation
            initialize_auto_instrumentation(auto_instrumentation)
        except Exception as e:
            _log('error', "Error installing OpenTelemetry auto-instrumentation: {}".format(e))
            safe_remove_from_path(current_pkg_dir)
    else:
        _log('warning', "Not importing OpenTelemetry Python auto-instrumentation. Errors {}, conflicts {}. Set OTEL_INJECTOR_LOG_LEVEL=debug for more details".format(len(errors), len(conflicts)))
        safe_remove_from_path(current_pkg_dir)

def check_otlp_proto(): 
    """
    Python default export protocol uses gRPC, but the operator requirements.txt don't package
    the grpc exporter. We verify that the config supplied explicitly 'http/protobuf' or we 
    refuse to auto-instrument.
    
    Returns:
        True if OTLP protocol is acceptable, False otherwise
    """
    proto = os.environ.get('OTEL_EXPORTER_OTLP_PROTOCOL')
    if (proto is None) or (proto == 'grpc') or (proto == ''):
        _log('warning', "gRPC export protocol not supported and it's default for Python, use OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf for auto-instrumentation")
        return False
    return True

def check_python_version():
    """
    Check if Python version is >= 3.9.
    
    Returns:
        True if version is acceptable, False otherwise
    """
    if sys.version_info < (3, 9):
        _log('error', "Python version 3.9 or higher required for auto-instrumentation")
        return False
    return True

def inject():
    if not check_python_version():
        return
    if not check_otlp_proto():
        return
    verify_and_load()

inject()
