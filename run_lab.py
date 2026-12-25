"""Start the vulnerable lab on http://localhost:5001 (explicit opt-in)."""
import os
import sys

if __name__ == "__main__":
    if "--i-understand" not in sys.argv:
        raise SystemExit("This starts intentionally vulnerable code. Re-run with: python run_lab.py --i-understand")
    os.environ["WEBGUARD_ENABLE_LAB"] = "1"
    from lab import create_lab
    print("Vulnerable lab: http://localhost:5001  (Ctrl+C to stop)")
    create_lab().run(host="127.0.0.1", port=5001, debug=False)
