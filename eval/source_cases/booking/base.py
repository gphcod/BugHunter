def book(ledger, reference, amount):
    if not ledger.contains(reference):
        ledger.record(reference, amount)
