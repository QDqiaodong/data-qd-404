# Hot and cold instrument diagnostic storage

Instrument clients append diagnostic text to a hot SQLite WAL log and receive a sequence number. The gateway archives the next immutable prefix of up to 32 records to a separate cold SQLite WAL database. It checks the receipt and reads the copied page before it requests trimming. Trim validates the exact original prefix inside a hot write transaction. An interruption after cold commit can replay the same rows. New hot writes continue during copying. The gateway's `/records?start=0&end=32` reads `(start,end]` from one hot snapshot and fills the archived portion from cold storage.

`POST /cold-cutover` with `{"cold":"host:port"}` replaces the cold store while the gateway keeps serving. The target may be empty or hold a contiguous prefix of the same log; each retained page is compared byte-for-byte and missing pages are copied, then the hot store atomically records the new route in its own WAL database. Success returns the same `cold` address. Divergent records answer 409, an unreachable target 503, and a second different target while one is in progress 409. Repeating an effective target answers 200 again. Because the route lives in the hot store, a gateway killed mid-copy reopens with its old arguments on the old route and the same target can be retried; after success a reopened gateway reads the new cold store directly.

A trim may arrive while a cutover is in flight. The hot store rejects a trim that would remove records the routed cold store lacks, so a late old trim either loses to a raced archive or is refused with 409; either way every acknowledged sequence stays readable at its original body and later archiving continues. Each archive copies and verifies under a lock but trims after releasing it, so a held target ingest or an in-flight trim never blocks queries or appends for more than the normal request.

Python 3.11 with standard-library SQLite. Backends run on a trusted internal network and the baseline uses one archive coordinator. Append retries create new records. Cold records are kept indefinitely. Compose runs four independent containers and uses temporary databases. It reuses the cached verifier image unless `DIAGNOSTIC_IMAGE` selects another compatible local image.

The synthetic demo rejects an invalid trim proof, races four producers with archive movement, and checks exact ordering and bytes for 76 acknowledged records across cold cutoffs 32 and 64. It then runs the 64-record cutover acceptance with a held target ingest and a pending old trim, kills and reopens the real gateway process, and checks the interrupted-copy retry path.

```sh
python3 -B -m unittest -v
python3 -B demo.py
sh check.sh
```
