from setuptools import setup, find_packages

setup(
    name="ai-security-framework",
    version="1.0.0",
    description="AI-powered automated security testing framework for detecting vulnerabilities in authentication and password reset flows",
    author="Security Research Team",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    python_requires=">=3.10",
    install_requires=[
        "httpx>=0.25.0",
        "aiohttp>=3.9.0",
        "cryptography>=41.0.0",
        "PyJWT>=2.8.0",
        "scikit-learn>=1.3.0",
        "numpy>=1.24.0",
        "fastapi>=0.104.0",
        "uvicorn>=0.24.0",
        "click>=8.1.0",
        "pyyaml>=6.0.1",
        "rich>=13.7.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "pytest-asyncio>=0.21.0",
            "pytest-cov>=4.1.0",
        ],
        "ml": [
            "xgboost>=2.0.0",
            "transformers>=4.36.0",
            "torch>=2.1.0",
        ],
        "report": [
            "jinja2>=3.1.0",
            "weasyprint>=60.0",
            "pdfkit>=1.0.0",
        ],
        "all": [
            "xgboost>=2.0.0",
            "transformers>=4.36.0",
            "torch>=2.1.0",
            "jinja2>=3.1.0",
            "weasyprint>=60.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "aisf=src.cli:main",
        ],
    },
    include_package_data=True,
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
    ],
)
