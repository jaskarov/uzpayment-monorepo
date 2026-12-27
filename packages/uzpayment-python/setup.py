from setuptools import setup, find_packages

setup(
    name="uzpayment",
    version="2.0.0",
    packages=find_packages(),
    author="Jasper",
    author_email="salomh46@gmail.com",
    description="Universal Payment Gateway SDK for Uzbekistan (Click, Payme, Uzum Bank, Paynet)",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    url="https://github.com/jaskarov/uzpayment-monorepo",
    license="MIT",
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
)
