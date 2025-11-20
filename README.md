# pypi_to_opensearch

## Overview

PyPI to OpenSearch is a Python module designed to process and index Python package metadata from PyPI into an OpenSearch instance. This tool leverages the Bandersnatch library to mirror PyPI packages and extract metadata, which is then indexed for search and analysis.

## Features

- **Metadata Extraction**: Extracts metadata from various package formats including tar, zip, and wheel files.
- **OpenSearch Integration**: Indexes extracted metadata into an OpenSearch instance for efficient searching and querying.
- **Error Handling**: Robust error handling for unsupported formats and corrupt files.
- **Asynchronous Processing**: Utilizes asynchronous processing for efficient package handling.

## Installation

To install the necessary dependencies, use Poetry:

```bash
poetry install
```

# Usage

To run the PyPI to OpenSearch module, execute the following command:

```bash
poetry run pypi_to_opensearch -c /path/to/your/bandersnatch.conf
```

Ensure that your configuration file is correctly set up to point to your OpenSearch instance and desired PyPI mirror settings.

# Configuration

The configuration is managed via a Bandersnatch configuration file. Key settings include:

- OpenSearch Host and Port: Define the connection details for your OpenSearch instance.
- Mirror Directory: Specify the directory where PyPI packages will be mirrored.
