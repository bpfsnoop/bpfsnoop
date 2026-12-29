# String expressions

Use `str(x, size)` to read a kernel string. **The size is in bytes and includes
the terminating NUL.** The value ends at the first NUL or after `size - 1`
bytes, whichever comes first. The terminator itself is never displayed.

For a byte array, `str(x)` uses the array's declared length. For a pointer,
supply a positive size explicitly.

## Output and comparisons

`--filter-arg` and `--output-arg` compare the same value that `str()` displays,
including any truncation. For example, when `dev->name` contains `"lo"`:

| Expression | Output | Equal to `"l"` | Equal to `"lo"` |
| --- | --- | --- | --- |
| `str(dev->name, 1)` | `""` | false | false |
| `str(dev->name, 2)` | `"l"` | true | false |
| `str(dev->name, 3)` | `"lo"` | false | true |
| `str(dev->name)` | `"lo"` | false | true |

To distinguish `"lo"` from a longer name such as `"local"`, use the full
array or allow at least four bytes. Three bytes leave room for only
`"lo"` and the NUL, so both names would match.

```sh
bpfsnoop -k generic_xdp_install \
  --filter-arg 'str(dev->name) == "lo"' \
  --output-arg 'str(dev->name)'
```

Use `==` or `!=` with a double-quoted literal on either side. Comparisons
support a read size of up to 256 bytes and literals of up to 255 bytes
without embedded NULs. Both operators return false if the read fails or
the ring buffer has no space for the comparison.

`--read` supports string output with the same size rules. String literal
comparisons are available only in `--filter-arg` and `--output-arg`.
