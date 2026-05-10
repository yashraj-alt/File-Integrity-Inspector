# File Integrity Inspector

A **File Integrity Inspector** is a security tool used to detect unauthorized modifications in log files or any critical files by computing and verifying cryptographic hashes (SHA-256). This project guides you through building a simple, effective tool to track file integrity and identify tampering.

---

## Project Overview

The tool will:

* Accept a file or directory path as input.
* Compute SHA-256 hashes for each file.
* Store these hashes securely for future reference.
* Compare current file hashes against stored hashes to detect changes.
* Allow manual re-initialization or update of the stored hashes.


```


