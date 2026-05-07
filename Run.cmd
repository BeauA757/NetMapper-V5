@echo off
REM NetMapper V5 - Standard Full Enrichment Scan
REM You will be prompted interactively for SSH/WinRM credentials.
REM Press Enter at any credential prompt to skip that collector.
python netmapper_v5.py scan "192.168.100.1-192.168.109.253" ^
  --label "Full Enriched Scan" ^
  --db snapshots.db ^
  --outdir . ^
  --workers 128 ^
  --skip-ping ^
  --enable-snmp ^
  --enable-ssh ^
  --enable-winrm
