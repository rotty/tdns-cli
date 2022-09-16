#!/bin/sh

pod=$(podman pod create -p [::1]:5301:5301/tcp -p [::1]:5301:5301/udp -p [::1]:5302:5302/tcp -p [::1]:5302:5302/udp)
echo podman run --pod "$pod" --init -it localhost/tdns-test-01
echo podman run --pod "$pod" --init -it localhost/tdns-test-02
