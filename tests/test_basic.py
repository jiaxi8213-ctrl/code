"""
基础功能测试模块
测试WAF核心模块的功能
"""

import pytest
import json
from unittest.mock import MagicMock, Mock, patch

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.core.parser import RequestParser, RequestInfo, parse_request
from src.core.normalizer import RequestNormalizer, normalize_request
from src.core.interceptor import WAFInterceptor
from src.rules.rules_manager import Rule, RulesManager


def create_mock_request(method="GET", path="/test", url="http://localhost:5000/test",
                       query_string=b"", args=None, headers=None, 
                       body=None, form=None, remote_addr="127.0.0.1"):
    """
    创建模拟的Flask请求对象
    
    Args:
        method: HTTP方法
        path: 请求路径
        url: 完整URL
        query_string: 查询字符串字节
        args: 查询参数字典
        headers: 请求头列表
        body: 请求体字节
        form: 表单数据字典
        remote_addr: 远程地址
        
    Returns:
        Mock: 模拟的请求对象
    """
    mock = MagicMock()
    
    mock.method = method
    mock.path = path
    mock.url = url
    mock.query_string = query_string
    mock.remote_addr = remote_addr
    
    # args: dict-like object
    mock.args = args if args is not None else {}
    
    # headers: iterable of tuples
    if headers is not None:
        mock.headers = headers
    else:
        mock.headers = []
    
    # get_data: returns body bytes
    mock.get_data.return_value = body if body is not None else b""
    
    # form: dict-like
    mock.form = form if form is not None else {}
    
    return mock


class TestRequestParser:
    """测试请求解析模块"""
    
    def test_request_info_creation(self):
        """测试RequestInfo对象创建"""
        info = RequestInfo()
        assert info.method == "UNKNOWN"
        assert info.path == ""
        assert info.query_params == {}
        assert info.headers == {}
        assert info.cookies == {}
        assert info.body is None
        assert info.normalized == False
    
    def test_request_info_to_dict(self):
        """测试RequestInfo转换为字典"""
        info = RequestInfo()
        info.method = "GET"
        info.path = "/test"
        info.client_ip = "127.0.0.1"
        
        result = info.to_dict()
        
        assert result["method"] == "GET"
        assert result["path"] == "/test"
        assert result["client_ip"] == "127.0.0.1"
    
    def test_parse_query_params_simple(self):
        """测试解析简单查询参数"""
        mock_request = create_mock_request(
            method="GET",
            path="/test",
            url="http://localhost:5000/test?key1=value1&key2=value2",
            query_string=b"key1=value1&key2=value2",
            args={"key1": "value1", "key2": "value2"}
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.query_params["key1"] == "value1"
        assert info.query_params["key2"] == "value2"
    
    def test_parse_query_params_numeric(self):
        """测试解析数值类型查询参数"""
        mock_request = create_mock_request(
            method="GET",
            path="/test",
            url="http://localhost:5000/test?num=123&float=3.14",
            query_string=b"num=123&float=3.14",
            args={"num": "123", "float": "3.14"}
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.query_params["num"] == 123
        assert info.query_params["float"] == 3.14
    
    def test_parse_headers(self):
        """测试解析HTTP头"""
        mock_request = create_mock_request(
            headers=[
                ("Content-Type", "application/json"),
                ("User-Agent", "TestAgent"),
                ("Accept", "*/*"),
            ]
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.headers["content-type"] == "application/json"
        assert info.headers["user-agent"] == "TestAgent"
        assert info.headers["accept"] == "*/*"
    
    def test_parse_cookies(self):
        """测试解析Cookie"""
        mock_request = create_mock_request(
            headers=[
                ("Cookie", "session=abc123; user_id=42; token=xyz"),
            ]
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.cookies["session"] == "abc123"
        assert info.cookies["user_id"] == "42"
        assert info.cookies["token"] == "xyz"
    
    def test_parse_client_ip_direct(self):
        """测试直接连接时的IP识别"""
        mock_request = create_mock_request(remote_addr="192.168.1.100")
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.client_ip == "192.168.1.100"
        assert info.remote_addr == "192.168.1.100"
    
    def test_parse_client_ip_with_proxy(self):
        """测试通过代理时的IP识别"""
        mock_request = create_mock_request(
            headers=[
                ("X-Forwarded-For", "203.0.113.50, 70.41.3.18, 150.172.238.178"),
            ],
            remote_addr="127.0.0.1"
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.client_ip == "203.0.113.50"
    
    def test_parse_json_body(self):
        """测试解析JSON请求体"""
        mock_request = create_mock_request(
            method="POST",
            path="/api/data",
            url="http://localhost:5000/api/data",
            headers=[
                ("Content-Type", "application/json"),
            ],
            body=b'{"name": "test", "value": 123}'
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.body["name"] == "test"
        assert info.body["value"] == 123
        assert info.content_type == "application/json"
    
    def test_parse_url_path(self):
        """测试URL路径解析"""
        mock_request = create_mock_request(
            path="/api/users/123"
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.path == "/api/users/123"
    
    def test_parse_empty_body(self):
        """测试空请求体"""
        mock_request = create_mock_request(
            method="GET",
            body=b""
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.body is None
        assert info.body_raw == b""
        assert info.content_length == 0


class TestRequestNormalizer:
    """测试请求规范化模块"""
    
    def test_normalize_string_basic(self):
        """测试基础字符串规范化"""
        normalizer = RequestNormalizer()
        
        result = normalizer.normalize_string("  hello world  ")
        assert result == "hello world"
    
    def test_normalize_string_url_decode(self):
        """测试URL解码规范化"""
        normalizer = RequestNormalizer()
        
        result = normalizer.normalize_string("hello%20world")
        assert result == "hello world"
    
    def test_normalize_string_control_chars(self):
        """测试移除控制字符"""
        normalizer = RequestNormalizer()
        
        result = normalizer.normalize_string("hello\x00world\x1f")
        assert result == "helloworld"
    
    def test_normalize_request_with_request_info(self):
        """测试规范化RequestInfo对象"""
        mock_request = create_mock_request(
            method="GET",
            path="/test",
            url="http://localhost:5000/test"
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        normalizer = RequestNormalizer()
        normalized, notes = normalizer.normalize(info)
        
        assert normalized["normalized"] == True
        assert "normalization_notes" in normalized
    
    def test_detect_sql_injection(self):
        """测试SQL注入检测"""
        mock_request = create_mock_request(
            method="GET",
            path="/test",
            query_string=b"search=' OR '1'='1",
            args={"search": "' OR '1'='1"}
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        normalizer = RequestNormalizer()
        threats = normalizer.detect_threats(info)
        
        assert len(threats["sql_injection"]) > 0
    
    def test_detect_xss(self):
        """测试XSS检测"""
        mock_request = create_mock_request(
            method="GET",
            path="/test",
            query_string=b"q=<script>alert('xss')</script>",
            args={"q": "<script>alert('xss')</script>"}
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        normalizer = RequestNormalizer()
        threats = normalizer.detect_threats(info)
        
        assert len(threats["xss"]) > 0
    
    def test_detect_path_traversal(self):
        """测试路径遍历检测"""
        mock_request = create_mock_request(
            method="GET",
            path="/test/../../../etc/passwd"
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        normalizer = RequestNormalizer()
        threats = normalizer.detect_threats(info)
        
        assert len(threats["path_traversal"]) > 0
    
    def test_no_threats_detected(self):
        """测试正常请求无威胁"""
        mock_request = create_mock_request(
            method="GET",
            path="/api/users",
            query_string=b"page=1&limit=10",
            args={"page": "1", "limit": "10"}
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        normalizer = RequestNormalizer()
        threats = normalizer.detect_threats(info)
        
        # 所有威胁列表应该为空
        assert len(threats["sql_injection"]) == 0
        assert len(threats["xss"]) == 0
        assert len(threats["path_traversal"]) == 0


class TestRulesManager:
    """测试规则管理模块"""
    
    def test_rule_creation(self):
        """测试规则创建"""
        rule_data = {
            "name": "test_rule",
            "description": "Test rule",
            "action": "block",
            "priority": 10,
            "conditions": [
                {"type": "path", "operator": "eq", "value": "/admin"}
            ],
            "enabled": True
        }
        
        rule = Rule(rule_data)
        
        assert rule.name == "test_rule"
        assert rule.action == "block"
        assert rule.priority == 10
        assert rule.enabled == True
    
    def test_rule_match_exact(self):
        """测试精确匹配规则"""
        rule_data = {
            "name": "match_path",
            "action": "block",
            "conditions": [
                {"type": "path", "operator": "eq", "value": "/admin"}
            ],
            "enabled": True
        }
        
        rule = Rule(rule_data)
        request_info = {"path": "/admin", "method": "GET"}
        
        matched, matched_type = rule.matches(request_info)
        
        assert matched == True
        assert matched_type == "path"
    
    def test_rule_no_match(self):
        """测试规则不匹配"""
        rule_data = {
            "name": "match_path",
            "action": "block",
            "conditions": [
                {"type": "path", "operator": "eq", "value": "/admin"}
            ],
            "enabled": True
        }
        
        rule = Rule(rule_data)
        request_info = {"path": "/public", "method": "GET"}
        
        matched, matched_type = rule.matches(request_info)
        
        assert matched == False
        assert matched_type is None
    
    def test_rule_match_contains(self):
        """测试包含匹配规则"""
        rule_data = {
            "name": "block_sql",
            "action": "block",
            "conditions": [
                {"type": "query", "operator": "contains", "value": "SELECT"}
            ],
            "enabled": True
        }
        
        rule = Rule(rule_data)
        request_info = {"path": "/search", "query_string": "SELECT * FROM users"}
        
        matched, matched_type = rule.matches(request_info)
        
        assert matched == True
    
    def test_rule_match_regex(self):
        """测试正则匹配规则"""
        rule_data = {
            "name": "block_numeric_id",
            "action": "block",
            "conditions": [
                {"type": "path", "operator": "regex", "value": r"/user/\d+"}
            ],
            "enabled": True
        }
        
        rule = Rule(rule_data)
        
        # 匹配
        assert rule.matches({"path": "/user/123"})[0] == True
        # 不匹配
        assert rule.matches({"path": "/user/abc"})[0] == False
    
    def test_rules_manager_add(self):
        """测试添加规则"""
        manager = RulesManager(storage="memory")
        
        rule = Rule({
            "name": "new_rule",
            "action": "allow",
            "conditions": [],
            "enabled": True
        })
        
        result = manager.add_rule(rule)
        
        assert result == True
        assert "new_rule" in manager.rules
    
    def test_rules_manager_remove(self):
        """测试移除规则"""
        manager = RulesManager(storage="memory")
        
        result = manager.remove_rule("allow_health_check")
        
        assert result == True
        assert "allow_health_check" not in manager.rules
    
    def test_rules_manager_check_request(self):
        """测试检查请求"""
        manager = RulesManager(storage="memory")
        
        # 正常请求应该被允许
        action, rule, matched = manager.check_request({"path": "/home"})
        
        assert action == "allow"
    
    def test_rules_manager_priority(self):
        """测试规则优先级"""
        manager = RulesManager(storage="memory")
        
        # 获取所有规则
        rules = manager.get_all_rules()
        
        # 验证规则按优先级排序
        for i in range(len(rules) - 1):
            assert rules[i].priority <= rules[i + 1].priority
    
    def test_rule_disabled(self):
        """测试禁用的规则不匹配"""
        rule_data = {
            "name": "disabled_rule",
            "action": "block",
            "conditions": [
                {"type": "path", "operator": "eq", "value": "/secret"}
            ],
            "enabled": False
        }
        
        rule = Rule(rule_data)
        request_info = {"path": "/secret"}
        
        matched, matched_type = rule.matches(request_info)
        
        assert matched == False
    
    def test_rule_match_method(self):
        """测试方法匹配"""
        rule_data = {
            "name": "block_post",
            "action": "block",
            "conditions": [
                {"type": "method", "operator": "eq", "value": "POST"}
            ],
            "enabled": True
        }
        
        rule = Rule(rule_data)
        
        assert rule.matches({"method": "POST"})[0] == True
        assert rule.matches({"method": "GET"})[0] == False


class TestWAFInterceptor:
    """测试WAF拦截器"""
    
    def test_interceptor_creation(self):
        """测试拦截器创建"""
        interceptor = WAFInterceptor()
        
        assert interceptor.app is None
        assert len(interceptor._before_request_handlers) == 0
        assert len(interceptor._after_request_handlers) == 0
    
    def test_interceptor_with_app(self):
        """测试带应用的拦截器"""
        from flask import Flask
        
        app = Flask(__name__)
        interceptor = WAFInterceptor(app)
        
        assert interceptor.app is app
    
    def test_before_request_handler(self):
        """测试before_request处理器注册"""
        interceptor = WAFInterceptor()
        
        @interceptor.before_request
        def my_handler(request_info, normalized_data):
            return None
        
        assert len(interceptor._before_request_handlers) == 1
    
    def test_after_request_handler(self):
        """测试after_request处理器注册"""
        interceptor = WAFInterceptor()
        
        @interceptor.after_request
        def my_handler(request_info, normalized_data, response):
            return response
        
        assert len(interceptor._after_request_handlers) == 1


class TestFlaskApp:
    """测试Flask应用集成"""
    
    def test_app_creation(self):
        """测试应用创建"""
        from app import create_app
        
        app = create_app()
        
        assert app is not None
        from flask import Flask
        assert isinstance(app, Flask)
    
    def test_health_endpoint(self):
        """测试健康检查端点"""
        from app import create_app
        
        app = create_app()
        client = app.test_client()
        
        response = client.get("/health")
        data = json.loads(response.data)
        
        assert response.status_code == 200
        assert data["status"] == "healthy"
    
    def test_ping_endpoint(self):
        """测试ping端点"""
        from app import create_app
        
        app = create_app()
        client = app.test_client()
        
        response = client.get("/ping")
        
        assert response.status_code == 200
        assert response.data == b"PONG"
    
    def test_api_test_endpoint(self):
        """测试API测试端点"""
        from app import create_app
        
        app = create_app()
        client = app.test_client()
        
        response = client.get("/api/test")
        
        # 可能返回200或403（如果检测到威胁）
        assert response.status_code in [200, 403]
    
    def test_rules_endpoint(self):
        """测试规则端点"""
        from app import create_app
        
        app = create_app()
        client = app.test_client()
        
        response = client.get("/api/rules")
        data = json.loads(response.data)
        
        assert response.status_code == 200
        assert "rules" in data
        assert "rules_count" in data
    
    def test_request_info_endpoint(self):
        """测试请求信息端点"""
        from app import create_app
        
        app = create_app()
        client = app.test_client()
        
        response = client.get("/api/request/info")
        
        assert response.status_code == 200
        data = json.loads(response.data)
        assert "parsed" in data or "original_request" in data
    
    def test_index_endpoint(self):
        """测试首页端点"""
        from app import create_app
        
        app = create_app()
        client = app.test_client()
        
        response = client.get("/")
        data = json.loads(response.data)
        
        assert response.status_code == 200
        assert "service" in data
        assert "version" in data
    
    def test_api_info_endpoint(self):
        """测试API信息端点"""
        from app import create_app
        
        app = create_app()
        client = app.test_client()
        
        response = client.get("/api")
        data = json.loads(response.data)
        
        assert response.status_code == 200
        assert "name" in data
        assert "version" in data


class TestEdgeCases:
    """测试边界情况"""
    
    def test_empty_path(self):
        """测试空路径"""
        mock_request = create_mock_request(path="")
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.path == ""
    
    def test_special_characters_in_path(self):
        """测试路径中的特殊字符"""
        mock_request = create_mock_request(path="/api/users/john%40example.com")
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert "%40" in info.path or info.path == "/api/users/john@example.com"
    
    def test_unicode_in_path(self):
        """测试路径中的Unicode字符"""
        mock_request = create_mock_request(path="/api/测试")
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.path is not None
    
    def test_large_headers(self):
        """测试大量请求头"""
        headers = [(f"X-Custom-{i}", f"value-{i}") for i in range(50)]
        mock_request = create_mock_request(headers=headers)
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert len(info.headers) == 50
    
    def test_empty_query_string(self):
        """测试空查询字符串"""
        mock_request = create_mock_request(
            query_string=b"",
            args={}
        )
        
        parser = RequestParser(mock_request)
        info = parser.parse()
        
        assert info.query_string == ""
        assert info.query_params == {}


# 导入Flask（用于类型检查）
from flask import Flask
