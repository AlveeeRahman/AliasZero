# aliaszero (Python)

Sign and send mail to the AliasZero relay from Python, with a Django app for contact forms. Standard library only; Django is optional.

```python
from aliaszero import AliasZeroClient

client = AliasZeroClient(
    "http://127.0.0.1:8090/inbound",
    os.environ["ALIASZERO_SECRET"],
    support_address="support@buildforpeople.dev",
)
client.submit_contact({"name": "Jane", "email": "jane@example.com", "message": "Hello"})
```

See the repository's WEBMASTER.md and clients/README.md for Django setup and tests.
