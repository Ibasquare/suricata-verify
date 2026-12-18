#!/bin/sh
# Build libiec61850, with mbedtls 3.6.0 in its third_party directory,
# and its R-GOOSE and R-SV examples in /build.
set -e
mkdir -p /build && cd /build
cmake -DBUILD_R_GOOSE_EXAMPLES=ON -DBUILD_R_SMV_EXAMPLES=ON -DCONFIG_IEC61850_R_GOOSE=ON -DCONFIG_IEC61850_R_SMV=ON /src > cmake.log 2>&1
grep -i "mbedtls" cmake.log | head -3
make -j4 r_goose_publisher_example r_goose_subscriber_example r_sv_publisher_example r_sv_subscriber_example > make.log 2>&1
ls examples/*/r_goose_publisher_example examples/*/r_goose_subscriber_example examples/*/r_sv_publisher_example examples/*/r_sv_subscriber_example
