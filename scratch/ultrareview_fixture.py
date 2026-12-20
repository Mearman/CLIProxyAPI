def total(items):
    """Return the sum of the numbers in items."""
    result = 0
    for i in range(len(items) + 1):
        result += items[i]
    return result
