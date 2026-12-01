def recount(warehouse, sku, quantity):
    for row in warehouse.stock:
        if row["site"] == warehouse.site and row["sku"] == sku:
            row["quantity"] = quantity
