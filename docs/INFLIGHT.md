# Several requests in the device at once (`-q`)

By default `devc-vcrypto` keeps one data request in the device at a time. Started with
`-q N` (2 to 8) it keeps up to N data requests in the device together, from different
clients or from different threads of one client. The resource manager still has one
dispatch thread and no locks around its own state; the device works while that thread
receives the next message.

```sh
devc-vcrypto -q 4          # up to 4 data requests in the device
cat /dev/vcrypto           # in flight      : at most 4 (-q), now 2, peak 4; submitted while 0/1/2/3 others were in flight: ...
vctop                      # INFLIGHT 2 of 4   peak 4   overlapped ... (... %)   kept slot used ...
```

Evidence: [`evidence/inflight-run.log`](../evidence/inflight-run.log), recorded with
[`scripts/inflight.sh`](../scripts/inflight.sh) and checked with
`node tests/check-inflight.cjs`.

## How it works

- **A slot per request.** Each slot has its own DMA bounce buffer and owns five
  descriptors of the data queue: slot *k* uses descriptors 5*k* to 5*k*+4, so the head
  the device hands back names the slot. The data queue has 64 descriptors, enough for
  12 slots; the driver allows 8. If the device offers a smaller queue, or a slot buffer
  cannot be allocated, the driver says so in its log and keeps fewer slots, down to one.
  Control requests (session create and destroy) stay synchronous on the control queue,
  which they have to themselves.
- **The client waits in the kernel, not in the driver.** The cipher handler copies the
  request into a free slot, submits it and returns `_RESMGR_NOREPLY`. The client stays
  reply-blocked in QNX message passing while the dispatch thread receives the next
  message. A record per slot (`pending_t` in [`driver/main.c`](../driver/main.c)) says
  whom to answer.
- **The completion is handled at the waiting client's priority.** When the device
  returns something, the interrupt service thread sends a pulse to the driver's own
  channel at the priority of the most urgent client waiting. QNX delivers a pulse at its
  priority, so a completion for a priority-30 client is collected at 30 and one for a
  priority-10 client does not run above what that client could
  (`pulse_completion()` in [`driver/vcrypto_hw.c`](../driver/vcrypto_hw.c)).
- **One copy out.** `cipher_done()` answers with `MsgReplyv()` gathered straight from
  the slot's bounce buffer into the client's reply buffer, then wipes the slot (IV,
  input and result).
- **The last free slot is kept for a more urgent request.** A request may take the last
  free slot only if its client's priority is higher than that of every request in flight.
  QNX hands waiting messages to the dispatch thread in priority order, so when the device
  is full the most urgent waiting request is the next one taken, and it finds a slot. With
  clients of equal priority, `-q N` therefore keeps N-1 requests in the device.
- **The device is not trusted.** A returned head must be the head of a slot in flight,
  and the length the device claims to have written may not exceed that slot's writable
  bytes. Anything else marks the device broken, every waiting client gets `EIO`, and the
  driver exits for the supervisor to restart it, as on the one-at-a-time path.
- **Lost interrupts and device timeouts.** While requests are in flight the dispatch
  thread blocks with `dispatch_timeout()` of 100 ms; a completion found then counts as
  found by the watchdog, as on the one-at-a-time path. A request older than the device
  timeout (`-t`, default 5 s) ends the device: every waiting client gets `ETIMEDOUT`, the
  driver exits, and the supervisor starts a fresh instance that resets the device.
- **Sessions and descriptors.** Destroying a session (by its client, by a monitor's
  revocation, or because its descriptor closes) first waits for that session's requests
  in the device. A request whose descriptor another thread closes is still answered.
- **Fallbacks.** Without an interrupt thread (the kernel refused the attach and the
  driver polls) the driver goes back to one request at a time, after the slots in flight
  have finished.

## Measured

QEMU 11.1.0, TCG, x86_64 guest with two virtual CPUs, QEMU's builtin cryptodev backend,
MSI-X. Other virtual machines and a compiler run shared the host during the run, which is why
the throughput runs alternate between `-q 1` and `-q 4` and the table shows medians.

**Correctness and failure handling** (`vcadv depth 12 100`, at `-q 4` and `-q 8`, 9 checks each):

| check | `-q 4` | `-q 8` |
|---|---|---|
| D2: 12 threads, each with its own session, 100 requests each, every result compared with OpenSSL | 1200/1200 correct | 1200/1200 correct |
| D3: requests submitted while others were in the device | 687 of 1200, peak 3 | 521 of 1200, peak 7 |
| D4: device errors, completions found by the watchdog, requests left in flight | 0, 0, 0 | 0, 0, 0 |
| D5: clients killed with SIGKILL while their 64 KiB requests are in the device (8 rounds) | 32 killed; sessions back to the start, 50/50 correct afterwards | 32 killed; the same |
| D6: a session destroyed while three threads have requests on it in the device | the requests finish correctly, later ones get `ENOENT` | the same |
| D7: the descriptor closed by another thread during a request | answered, then `EBADF`; nothing hangs | the same |
| D8: a priority-30 client while priority-10 clients fill the device | 300/300 correct; kept slot used 8 times | 300/300 correct; kept slot used once |
| D9: afterwards | sessions, in flight, errors, watchdog: all back to the start | the same |

The existing adversarial tests, `vccombo` and the fuzzer also ran against the driver at
`-q 4`: 92 adversarial checks, the combine-message test and 240,000 fuzzed messages, all
passed, with 0 device errors and 0 completions found by the watchdog.

**Throughput** (`vcbench rate 5 4 BYTES`: four client processes at priority 10, each with
its own session, send without pause for 5 s; median of five alternating runs):

| request size | `-q 1` | `-q 4` | gain | `-q 4` faster |
|---|---|---|---|---|
| 64 KiB | 520 requests/s (488 to 571) | 694 requests/s (652 to 705) | +33 % | in 5 of 5 pairs |
| 4 KiB | 1943 requests/s (1706 to 2065) | 2925 requests/s (2387 to 3118) | +51 % | in 5 of 5 pairs |

One client gains nothing: it has only one request at a time.

**The price** (`vcbench load 1000 4`: a client at priority 30 sends 64-byte requests while
four clients at priority 10 send 64 KiB requests without pause):

| | `-q 1` | `-q 4` |
|---|---|---|
| priority 30 under load: median / p99 / max | 2051 / 3198 / 4332 us | 1655 / 4936 / 7028 us |
| background requests completed between two status reads of the urgent client | at most 2 (983 of 1000 samples: 2) | at most 5 (390 of 1000 samples: 3 or more) |
| the kept last slot went to the urgent client | – | 136 times |

The urgent client's median got shorter and its p99 and maximum longer (one run each; the
latency numbers vary between runs on this host). What changes reliably is the bound: with one request at a time at most 2 background requests complete between two
status reads of the urgent client (one already taken, one before the second read). With
`-q 4` the requests already in the device complete first, so more complete in between.

**Completions on the wrong MSI-X vector** (`vc-msix-fault` at `-q 4`, the fault of
[MSIX.md](MSIX.md) case 4: the device signals completions on the configuration vector, so
the completion thread is never woken). Four clients sent 3,939 requests in 5 s with 0
failed, then the known answers and the cross-check passed; 0 device errors, 435 completions
found by the watchdog, 0 woken by interrupt. The driver is slow, not wrong.

## Why one at a time stays the default

For a client with a deadline, one request at a time gives the smallest bound: it waits
for at most the one request already in the device, and the 64 KiB request limit bounds
that ([Real-time behaviour](../README.md#real-time-behaviour)). With `-q N` it can wait
for up to N-1 requests already in the device, and the kept slot only makes sure it gets
into the device without waiting for a slot. A system with several busy clients and no
such deadline can start the driver with `-q 4`.

## Limits

- Run on x86_64 with MSI-X only; not on AArch64 and not on the interrupt line. Of the
  MSI-X faults only the wrong vector was run at `-q 4`.
- The driver matches each completion to its slot by head descriptor and does not depend
  on the order in which the device completes requests, but only QEMU's builtin backend
  was tested; a device that completes out of order was not.
- A device that returns a head that is not in flight, or claims too many bytes, is
  checked in the code (`collect_locked()`); no test injects that fault.
- One dispatch thread still copies every request in and answers every client. The gain
  comes from the device working while that thread does so; it does not scale with the
  number of virtual CPUs.
