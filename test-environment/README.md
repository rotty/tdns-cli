# Test environment for `tdns`

To use this, you need to have `podman` and `buildah` installed.  Make
sure to run all scripts described below with this directory as working
directory.

Running `./build.sh` will create two podman images, named (by default)
`tdns-test-01` and `tdns-test-02`. Note that any previous images with
these names will be overwritten.  These two images are configured to
run a powerdns primary and secondary, with AFXR enabled, serving an
`example.org` zone.  The primary is provided with the shared TSIG keys
listed in `tsig-keys.txt`, and has Lua updatepolicy script that limits
those keys to specific DNS resources.

After building the images, you can run them inside a `podman` pod,
created by running `./start.sh`:

```
$ ./start.sh
podman run --pod ad8190436a38e0eec77e784d37c81c36e1419d0b107d03898abf16509e7b8387 --init -it localhost/tdns-test-01
podman run --pod ad8190436a38e0eec77e784d37c81c36e1419d0b107d03898abf16509e7b8387 --init -it localhost/tdns-test-02
```

The commands output by `start.sh` can then be launched in two
different terminals. `tdns` can now access these two nameservers on
the host ports 5301 and 5302 (primary and secondary, respectively).
You can make use of the `--ns-map` option to redirect requests to
those, skipping the usual lookup logic. For example, this command
should work now (running from the project root directory now):

```
cargo run -- update --server '[::1]:5301' --zone example.org \
    --ns-map 'example.org=[::1]:5301,[::1]:5302' \
    --key-file test-environment/tsig-keys.txt \
    --key 1.example.org --create --timeout 10 \
    1.tsig-protected.example.org TXT:hello-world
```

For now, this setup is for manual testing, but it should be the basis
for running "end-to-end" tests automatically.  It's not totally
faithful, due to the use of `--ns-map` option, but most of the `tdns
update` logic should be reachable this way.
