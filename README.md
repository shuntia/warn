# WARN

> [!WARNING]
> This repository DOES NOT include anything intended to be a program of any sort for production use.
> DO NOT use any code from this repository for ANY critical systems and the creator DOES NOT guarantee its functionality.
> The contents, as well as the format, are all subject to change unless otherwise stated.

This repository contains a piloting implementation for WARN, an experimental binary format for use in emergency alert dissemination.
If you came to this repository seeking the protocol's implementation, you are probably looking for `warn_proto`.

Compared to CAP, which spans up to hundreds of kilobytes with an unbounded limit, WARN is a constrained format that fits under 255B.
The idea is to preserve only the information needed for the first response, and leave the others out. Hence, it drops a large amount of information compared to the catch-all style of CAP.

The structure is simple enough for constrained embedded devices to make use of it, since most of the data is "copied" rather than "parsed" other than the crypto, which may stress low-end chips depending on performance and memory limits.
> Note: The cryptography will *likely* cause a stack overflow on low-end chips unless max stack size is expanded due to Ed25519-dalek requiring a relatively large stack.

## Layout

The ordered layout is as follows:

| 44B header for general information | Optional TLVs for flexibility | 4B Key ID | 64B Ed25519 signature |

Hence the smallest possible size is 112B. Please see the reference implementation for the field names.

## Security+Safety

The only portions read before analyzing the content is the magic, version, length, key ID. Then, it checks the whole packet from start to finish (other than the signature, of course) with the corresponding pk.
The data is packed according to the type, so there should be minimal difficulty dealing with alignment issues.

## Completeness

Many fields such as the minor alert fields are not complete with the corresponding alert types.

## Benchmarks/CAP2WARN

`cap2warn` converts CAP XML into WARN. This is not a clean conversion because the minor values are fixed to 0 given that it doesn't affect size.

Benchmark results obtained from the included dataset from FEMA (`historical.xml`) are as follows.

| Format |	Average size |
|-------|--------------|
| Original CAP XML |	7,701.72 bytes |
| Gzip |	4,187.45 bytes |
| XZ |	4,445.48 bytes |
| EXI with compression and schema |	3,875.98 bytes |
| WARN |	142.91 bytes |

WARN is lossy, so this comparison is somewhat unfair.
The shortest WARN alert was 118B, the longest 184B for this dataset.
