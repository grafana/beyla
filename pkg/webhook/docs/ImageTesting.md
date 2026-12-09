# Image testing

To build and test the injector image, first build the SDK artifacts and the image with:

```sh
make -C sdk build-image IMAGE=injector
```

Then you can see what it does by running the image on a local folder:

```sh
mkdir temp
docker run -e MOUNT_PATH=/__otel_sdk_auto_instrumentation__ --rm \
  -v $(pwd)/temp:/__otel_sdk_auto_instrumentation__ \
  injector
```
