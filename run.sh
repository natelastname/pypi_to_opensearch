#!/bin/bash
# Created on 2025-06-24T16:38:15-04:00
# Author: nate

set -eo pipefail
DIR=$(dirname "$(readlink -f "$0")")

source "$DIR/.env"
pushd "$DIR"
trap "popd" EXIT

CONF_FILE="$DIR/bandersnatch.conf"
DOCKER_IMAGE='pypa/bandersnatch'
DOCKER_TAG="latest"

poetry run pypi_to_opensearch -c "$CONF_FILE"
