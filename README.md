# Project very_insecure_server

This is the Lab task for "Secure Application development" discipline

The goal is to make an example of insecure app.

I could not find ways to make this server more insecure.

> [go-blueprint](https://github.com/Melkeydev/go-blueprint) was used to create initial structure.


## MakeFile


Build the application
```bash
make build
```

Run the application
```bash
make run
```

Shutdown DB Container
```bash
make docker-down
```

Live reload the application:
```bash
make watch
```


Clean up binary from the last build:
```bash
make clean
```
