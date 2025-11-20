#!/bin/bash
# Created on 2025-06-24T16:38:15-04:00
# Author: nate

set -eo pipefail
DIR=$(dirname "$(readlink -f "$0")")
TEMP_DIR=$(mktemp -d)
pushd "$DIR"

function clean_up(){
    echo "cleaning up ..."
    rm -rf ""
    popd
}
trap "clean_up $TEMP_DIR" EXIT

CONF_FILE="$DIR/bandersnatch.debug.conf"

poetry run pypi_to_opensearch -c "$CONF_FILE"
