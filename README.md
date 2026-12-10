# Hot and cold instrument diagnostic storage

Instrument clients append diagnostic text to a hot SQLite WAL log and receive a sequence number. The gateway archives the next immutable prefix of up to 32 records to a separate cold SQLite WAL database. It checks the receipt and reads the copied page before it requests trimming. Trim validates the exact original prefix inside a hot write transaction. An interruption after cold commit can replay the same rows. New hot writes continue during copying. The gateway's `/records?start=0&end=32` reads `(start,end]` from one hot snapshot and fills the archived portion from cold storage.

Python 3.11 with standard-library SQLite. Backends run on a trusted internal network and the baseline uses one archive coordinator. Append retries create new records. Cold records are kept indefinitely. Compose runs four independent containers and uses temporary databases. It reuses the cached verifier image unless `DIAGNOSTIC_IMAGE` selects another compatible local image.

The synthetic demo rejects an invalid trim proof, races four producers with archive movement, and checks exact ordering and bytes for 76 acknowledged records across cold cutoffs 32 and 64.

```sh
python3 -B -m unittest -v
python3 -B demo.py
sh check.sh
```
