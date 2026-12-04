"""Mark wheels containing the optional native library as platform-specific."""

from pathlib import Path

from setuptools import Distribution, setup


class NativeDistribution(Distribution):
    def has_ext_modules(self) -> bool:
        native = Path(__file__).parent / "src/ampc_studio/_native"
        return any(native.glob("*.so")) or any(native.glob("*.dylib")) or any(native.glob("*.dll"))


setup(distclass=NativeDistribution)
