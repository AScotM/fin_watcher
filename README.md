# fin-watcher

Read-only Linux TCP socket and termination-state observer. Standard library only. Go 1.27 target.

## Build

```sh
go build -o fin-watcher .
go test ./...
```

## Examples

```sh
./fin-watcher -watch=0 -show-queue
sudo ./fin-watcher -watch=2s -watch-fin -show-durations -show-fin-details -show-state-history
./fin-watcher -watch=0 -format=json -stats
./fin-watcher -watch=2s -format=json -stats
./fin-watcher -watch=0 -remote-ip=::1
./fin-watcher -summary
```

JSON watch output is one JSON value per line. `-config` accepts a JSON file; duration fields are integer nanoseconds. Configuration files take precedence over CLI settings. Root may improve process attribution but is not necessary to read ordinary TCP tables.

## Interpretation

The tracker records observed states, not packet-level events or actual socket creation time. Socket identity includes endpoints and inode; inode changes (including transition to inode zero) may split a lifecycle. Disappeared sockets are removed after successful collection. History is capped at 128 entries per active socket. Process attribution is best effort, limited by permissions, namespace visibility and cache age. DNS is optional and may delay polling. Queue counters are kernel values; listening sockets have different queue semantics from established sockets.

## License

GPL-3.0-or-later.
