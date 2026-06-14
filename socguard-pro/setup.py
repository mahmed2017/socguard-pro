from setuptools import setup, find_packages

setup(
    name="socguard-pro",
    version="1.0.0",
    author="SOCGuard Pro Contributors",
    description="SOC Detection, Threat Intelligence & Incident Response CLI",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/socguard-pro",
    packages=find_packages(),
    install_requires=[
        "click>=8.1.7",
        "rich>=13.7.0",
        "requests>=2.31.0",
        "python-dateutil>=2.8.2",
        "jinja2>=3.1.3",
        "tabulate>=0.9.0",
        "colorama>=0.4.6",
        "watchdog>=4.0.0",
        "pandas>=2.2.0",
        "pyyaml>=6.0.1",
        "dnspython>=2.6.1",
    ],
    entry_points={
        "console_scripts": [
            "socguard=socguard.cli:cli",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Intended Audience :: Information Technology",
        "Development Status :: 5 - Production/Stable",
    ],
    python_requires=">=3.9",
)
