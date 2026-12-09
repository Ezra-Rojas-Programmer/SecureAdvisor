# Demo
Secure Advisor is a command-line utility which utilizes the Qwen language model for the classification of security logs as being either normal,
suspicious or malicious and can create a detection rule based on the selected log files. The next steps in improving this would be adding the
ability to display progress output and validate Sigma rules. The following is a short demonstration of the tool running all the way.

## Record a short demo (2 to 3 minutes)
Show these steps on screen (a screen recording, or a few clear screenshots):

1. Install and configure:
   ```
   pip install -r requirements.txt
   export QWEN_BASE_URL="http://your-server:8000/v1"
   export QWEN_API_KEY="your-api-key"
   ```
2. Show the help so viewers see the options:
   ```
   python logtriage.py --help
   ```
3. Run it on a real log and generate a rule:
   ```
   python logtriage.py --input ssh_auth_log.txt --output results.csv --rule sigma --rule-out rule.txt
   ```
4. Open `results.csv` and `rule.txt` to show the output.
5. Run the tests to show they pass:
   ```
   python -m pytest
   ```
6. Run the Semgrep static analysis scan:
   ```
   semgrep scan --config auto logtriage.py
   ```

## Example run

https://utsacloud-my.sharepoint.com/:v:/g/personal/ezra_rojas_my_utsa_edu/IQBeadu4CpsHSob1Q61zwIn2AfAnj1CdTzMT7aTNn6uWnrw?nav=eyJyZWZlcnJhbEluZm8iOnsicmVmZXJyYWxBcHAiOiJPbmVEcml2ZUZvckJ1c2luZXNzIiwicmVmZXJyYWxBcHBQbGF0Zm9ybSI6IldlYiIsInJlZmVycmFsTW9kZSI6InZpZXciLCJyZWZlcnJhbFZpZXciOiJNeUZpbGVzTGlua0NvcHkifX0&e=X5uQpC
