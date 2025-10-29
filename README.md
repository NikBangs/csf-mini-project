Mini Project: Prototype Antivirus (10 marks)

Files:
- simple_av.py        -- main scanner
- signatures.txt      -- list of SHA256 signatures (one per line)
- report.csv          -- generated after a scan
- quarantine/         -- contains quarantined files after scan

How to run:
1. Put files to scan in a folder, e.g., ./test_folder
2. Add known signature hash(es) to signatures.txt (one per line)
3. Run:
   python simple_av.py --target ./test_folder --auto-quarantine

What it does:
- Scans files recursively in target folder
- Detects files by signature (SHA256)
- Basic heuristics: suspicious extensions, presence of eval/exec, long base64 blobs, PE header
- Moves detected files to quarantine/ and writes a report.csv with detections

Testing:
- Create test_folder/eicar_test.txt with the EICAR test string:
  
  X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*

- Compute SHA256 and add to signatures.txt:

    Get-FileHash .\test_folder\filename.txt -Algorithm SHA256

- Run the scanner:

    python simple_av.py --target ./test_folder --auto-quarantine

Mapping to learning outcomes:
- Signature-based detection: implemented
- Heuristic analysis: simple token + base64 checks
- Quarantine: implemented (file moved)
- Reporting: CSV report produced
