def recount(warehouse, sku, quantity):
    for row in warehouse.stock:
        if row["sku"] == sku:
            row["quantity"] = quantity
