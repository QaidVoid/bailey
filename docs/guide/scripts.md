# Using bailey from scripts

A script needs to know whether the program failed or the sandbox did, and it needs the
program's output without anything of bailey's in between.

## The status

`bailey run`, `bailey shell`, `bailey audit` and `bailey env enter` exit with the status
of the program. When bailey has something to say instead, it uses the statuses that
`env`, `timeout` and container tools use:

| Status | Meaning |
| --- | --- |
| 124 | `--timeout` ended the run |
| 125 | Bailey failed, so the program was not started |
| 126 | The program was found and could not be executed |
| 127 | The program was not found |

```sh
bailey run --quiet --timeout 5m ./build.sh
case $? in
  0) echo "built" ;;
  124) echo "took too long" ;;
  125 | 126 | 127) echo "did not run" ;;
  *) echo "the build failed" ;;
esac
```

A program can exit with these numbers too. When that matters, ask for the report.

## The report

`--report` writes one JSON object to a file or, with `fd:N`, to a descriptor that the
script opened. None of it goes to standard output or standard error, and the program
does not inherit the descriptor.

```sh
bailey run --quiet --report run.json ./build.sh > build.log
jq -r '.status_from' run.json
```

```sh
bailey run --quiet --report fd:3 ./build.sh 3> run.json
```

| Field | Meaning |
| --- | --- |
| `status` | What bailey exits with |
| `status_from` | `target` when the program decided the status, `bailey` when bailey did |
| `error` | Why bailey did not run the program. Absent otherwise |
| `exit_code` | The program's own status, or `null` if it did not run |
| `signal` | The signal that ended the program, or `null` |
| `timed_out` | Whether `--timeout` ended the run |
| `applied` | The layers that hold |
| `skipped` | The layers the host could not provide, each with its `reason` |
| `kept`, `workspace` | What became of a [copy-on-write workspace](/guide/workspace), if there was one |

The report is written when the run is refused as well. Two cases leave no report: options
that are not valid, because `--report` is one of them, and a bailey that was ended by
SIGKILL, or by another signal before it began to set up the run. An empty file means that
bailey itself was ended.

Name a file that the program may not write. A program that can write it can change what
your script reads.

## Signals

Ctrl-C in a terminal reaches the program and its children, as it would without bailey. A SIGTERM,
SIGINT, SIGQUIT or SIGHUP sent to the bailey process is passed on to the program. In both
cases bailey stays until the program has ended. It then removes the mounts, settles the
workspace, runs the `post_exit` hooks, and exits with the program's status.

While a `pre_launch` hook or a mount command runs, the signal goes to that command. The
run is then refused, and the program is not started. What the command's shell started may
[need `exec`](/guide/hooks#post_exit) to be ended with it.

A program may ignore these signals, and bailey then keeps waiting. Use `--timeout`, or
[`bailey kill`](/reference/cli#bailey-kill) with the name of the run, to end it for
certain.

## Arguments

Everything after the program is passed on as the bytes it is, so a file name in any
encoding arrives unchanged. Bailey's own options go before the program.
