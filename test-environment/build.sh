#!/bin/sh

# SPDX-License-Identifer: MIT
# Copyright © 2026, Andreas Rottmann <rotty@r0tty.org>

set -e

image_prefix=tdns-test-
if [ -n "$1" ]; then
    image_prefix="$1"
fi

#
# Create a baseline image, to be shared between primary and secondary
#
primary=$(buildah from alpine:3.25)
buildah run "$primary" -- apk add --no-cache pdns pdns-backend-sqlite3
buildah run "$primary" -- mkdir /var/lib/pdns /var/run/pdns
buildah run "$primary" -- chown pdns: /var/lib/pdns /var/run/pdns
buildah run --user pdns:pdns "$primary" -- sqlite3 /var/lib/pdns/pdns.sqlite3 < pdns-schema-4.7.0.schema-sqlite.sql
baseline=$(buildah commit "$primary")

#
# Construct primary
#
buildah copy "$primary" pdns-primary.conf /etc/pdns/pdns.conf
buildah copy "$primary" dnsupdate-policy.lua /etc/pdns/dnsupdate-policy.lua

buildah copy "$primary" example.org.zone /tmp/example.org.zone
buildah run "$primary" -- pdnsutil zone load example.org /tmp/example.org.zone
buildah run "$primary" -- rm /tmp/example.org.zone
buildah run "$primary" -- pdnsutil zone set-kind example.org primary
buildah run "$primary" -- pdnsutil metadata set example.org ALSO-NOTIFY [::1]:5302
buildah run "$primary" -- pdnsutil metadata set example.org ALLOW-AXFR-FROM ::1/128
buildah run "$primary" -- pdnsutil metadata set example.org NOTIFY-DNSUPDATE 1
while IFS=':' read -r name algorithm secret; do
    buildah run "$primary" -- pdnsutil tsigkey import "$name" "$algorithm" "$secret" < /dev/null
done < tsig-keys.txt

buildah config --cmd "/usr/sbin/pdns_server" --user pdns:pdns "$primary"
buildah config --port 5301/tcp --port 5301/udp "$primary"
buildah commit "$primary" "${image_prefix}01"

#
# Construct secondary
#
secondary=$(buildah from "$baseline")
buildah copy "$secondary" pdns-secondary.conf /etc/pdns/pdns.conf
buildah run "$secondary" -- pdnsutil zone create-secondary example.org [::1]:5301

buildah config --cmd "/usr/sbin/pdns_server" --user pdns:pdns "$secondary"
buildah config --port 5302/tcp --port 5302/udp "$secondary"
buildah commit "$secondary" "${image_prefix}02"

# Clean up
buildah rm "$primary"
buildah rm "$secondary"
buildah rmi "$baseline"
