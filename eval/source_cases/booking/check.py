from service import book
from storage import Ledger

ledger = Ledger()
book(ledger, "order-a", 32)
book(ledger, "order-a", 32)
assert ledger.total() == 32, "retry posted the same credit twice"
