from minisweagent.security.metadata import detect_security_tags, score_security_relevance


def test_detect_security_tags_for_sql_and_input():
    content = """
def search_users(request, cursor):
    query = "SELECT * FROM users WHERE name = '%s'" % request.args["name"]
    return cursor.execute(query)
"""
    tags = detect_security_tags(content, "app/search.py")
    assert "input_boundary" in tags
    assert "sql_construction" in tags
    assert "sink" in tags


def test_score_security_relevance_prefers_security_files():
    content = "def authorize(user, role): return check_permission(user, role)"
    score = score_security_relevance(content, "security/auth.py")
    assert score > 1.0
