"""Elasticsearch query building utilities."""
from datetime import datetime
from typing import Dict, Any, Optional, List


def build_time_range_filter(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    timestamp_field: str = "timestamp"
) -> Optional[Dict[str, Any]]:
    """Build an Elasticsearch time range filter.

    Args:
        start_time: Start of time range
        end_time: End of time range
        timestamp_field: Name of the timestamp field

    Returns:
        Elasticsearch range filter or None if no time constraints
    """
    if not start_time and not end_time:
        return None

    time_range = {}
    if start_time:
        time_range["gte"] = start_time.isoformat()
    if end_time:
        time_range["lte"] = end_time.isoformat()

    return {"range": {timestamp_field: time_range}}


def build_term_filter(field: str, value: Any, keyword: bool = True) -> Dict[str, Any]:
    """Build an Elasticsearch term filter.

    Args:
        field: Field name
        value: Value to match
        keyword: Whether to use .keyword suffix for exact matching

    Returns:
        Elasticsearch term filter
    """
    field_name = f"{field}.keyword" if keyword and not field.endswith(".keyword") else field
    return {"term": {field_name: value}}


def build_terms_filter(field: str, values: List[Any], keyword: bool = True) -> Dict[str, Any]:
    """Build an Elasticsearch terms filter for multiple values.

    Args:
        field: Field name
        values: List of values to match
        keyword: Whether to use .keyword suffix

    Returns:
        Elasticsearch terms filter
    """
    field_name = f"{field}.keyword" if keyword and not field.endswith(".keyword") else field
    return {"terms": {field_name: values}}


def build_match_filter(field: str, value: str) -> Dict[str, Any]:
    """Build an Elasticsearch match filter for text search.

    Args:
        field: Field name
        value: Text to search for

    Returns:
        Elasticsearch match filter
    """
    return {"match": {field: value}}


def build_bool_query(
    must: Optional[List[Dict[str, Any]]] = None,
    should: Optional[List[Dict[str, Any]]] = None,
    must_not: Optional[List[Dict[str, Any]]] = None,
    filter_clauses: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """Build an Elasticsearch bool query.

    Args:
        must: Clauses that must match
        should: Clauses that should match (OR)
        must_not: Clauses that must not match
        filter_clauses: Filter clauses (like must but no scoring)

    Returns:
        Elasticsearch bool query
    """
    query = {"bool": {}}

    if must:
        query["bool"]["must"] = must
    if should:
        query["bool"]["should"] = should
    if must_not:
        query["bool"]["must_not"] = must_not
    if filter_clauses:
        query["bool"]["filter"] = filter_clauses

    return query


def add_time_range_to_query(
    query: Dict[str, Any],
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    timestamp_field: str = "timestamp"
) -> Dict[str, Any]:
    """Add time range filter to an existing query.

    Args:
        query: Existing Elasticsearch query
        start_time: Start of time range
        end_time: End of time range
        timestamp_field: Name of the timestamp field

    Returns:
        Query with time range filter applied
    """
    time_filter = build_time_range_filter(start_time, end_time, timestamp_field)
    if not time_filter:
        return query

    # Wrap query in bool if it isn't already
    if "bool" not in query:
        query = {"bool": {"must": [query]}}

    # Add time range to filter
    if "filter" not in query["bool"]:
        query["bool"]["filter"] = []
    elif not isinstance(query["bool"]["filter"], list):
        query["bool"]["filter"] = [query["bool"]["filter"]]

    query["bool"]["filter"].append(time_filter)

    return query
