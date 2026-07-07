"""Setup configuration for portpeek."""

from setuptools import setup, find_packages

setup(
    name="portpeek",
    version="1.0.0",
    description="Fast concurrent TCP port scanner CLI with service detection",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="technicalanalysis00005-cell",
    license="MIT",
    packages=find_packages(),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "portpeek=portpeek.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Topic :: System :: Networking",
        "Topic :: Utilities",
    ],
)
