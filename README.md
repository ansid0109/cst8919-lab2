# CST8919 Lab 2: Building a Web App with Threat Detection using Azure Monitor and KQL

**Student Name**: Anoop Sidhu
**Student ID**: 040984994
**Course**: CST8919 DevOps - Security and Compliance
**Semester**: Summer 2026

---
## Demo Video

🎥 [Watch Demo Video](https://youtu.be/VJAoy1MnJY8)

---
## Test credentials

Defaults:

- Username: `admin`
- Password: `password`

You can override them with `VALID_USERNAME` and `VALID_PASSWORD` environment variables.

---
## Request format

Send `POST /login` with JSON like:

```json
{
	"username": "admin",
	"password": "password"
}
```

## What I Learned

- KQL refresher.
- Setting up alerts refresher.
- Deploying to app services directly from VS Code (using the azure extension).

---
## Challenges Faced

- The query for filtering errors was not working for a while.
- It was because the error logs were not pure JSON.
- Alerts took ~5 minutes to show up in my email.

---
## Improvements

- Reduce the frequency, getting an alert every minute is not very useful and leads to observer fatigue.
- Log the malicious attempt with more details, like the password used, useful in detecting bots.

## KQL Query

```
AppServiceConsoleLogs
| where TimeGenerated > ago(24h)
| extend rawJson = iif(
    ResultDescription startswith "{",
    ResultDescription,
    extract(@"(\{.*\})$", 1, ResultDescription)
)
| where isnotempty(rawJson)
| extend log = parse_json(rawJson)
| where tostring(log.event) == "login_attempt"
| where tostring(log.outcome) == "failed"
| project TimeGenerated, username = tostring(log.username), ip = tostring(log.ip), ResultDescription
| order by TimeGenerated desc
```

- This query works even if the log event is not pure JSON.
- Gets logs when both `login_attempt` and `failed` are present.