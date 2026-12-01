from service import recount
from storage import Warehouse

rows = [
    {"site": "east", "sku": "paper", "quantity": 5},
    {"site": "west", "sku": "paper", "quantity": 8},
]
recount(Warehouse("east", rows), "paper", 3)
assert [row["quantity"] for row in rows] == [3, 8], "recount overwrote another warehouse"
