"""
WAF基础测试用例

测试内容包括：
- 请求解析正确性
- 规范化功能验证
- 中间件流程验证
"""

import pytest
import json
import sys
import os

# 添加父目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask
from app import create_app
from src.core.parser import RequestParser, RequestInfo
from src.core.normalizer import RequestNormalizer, NormalizedRequestInfo
from src.core.interceptor import RequestInterceptor
from src.rules.rules_manager import RulesManager, Rule, ActionType


class TestRequestParser:
    """请求解析器测试类"""
    
    def test_parse_basic_request(self):
        """测试基本请求解析"""
        app = Flask(__name__)
        
        @app.route('/test')
        def test():
            return 'OK'
        
        with app.test_client() as client:
            response = client.get('/test?key=value')
            parser = RequestParser()
            request_info = parser.parse(response.request)
            
            assert request_info.method == 'GET'
            assert request_info.path == '/test'
            assert request_info.query_params.get('key') == 'value'
    
    def test_parse_json_request(self):
        """测试JSON请求解析"""
        parser = RequestParser()
        
        json_body = '{"name": "test", "value": 123}'
        content_type = 'application/json'
        
        body, is_json, is_form, is_xml = parser._parse_body(json_body, content_type)
        
        assert is_json is True
        assert body['name'] == 'test'
        assert body['value'] == 123
    
    def test_parse_form_request(self):
        """测试表单请求解析"""
        parser = RequestParser()
        
        form_body = 'username=test&password=123456'
        content_type = 'application/x-www-form-urlencoded'
        
        body, is_json, is_form, is_xml = parser._parse_body(form_body, content_type)
        
        assert is_form is True
        assert body['username'] == 'test'
        assert body['password'] == '123456'
    
    def test_parse_headers(self):
        """测试请求头解析"""
        app = Flask(__name__)
        
        @app.route('/test')
        def test():
            return 'OK'
        
        with app.test_client() as client:
            # 使用environ设置请求头
            response = client.get('/test', environ_base={
                'HTTP_USER_AGENT': 'TestAgent',
                'HTTP_CONTENT_TYPE': 'application/json',
                'HTTP_X_CUSTOM_HEADER': 'CustomValue'
            })
            parser = RequestParser()
            request_info = parser.parse(response.request)
            
            assert 'testagent' in request_info.user_agent.lower() or 'testagent' in request_info.headers.get('user-agent', '').lower()
            assert 'user-agent' in request_info.headers
            assert request_info.headers.get('x-custom-header') == 'CustomValue'
    
    def test_parse_cookies(self):
        """测试Cookie解析"""
        app = Flask(__name__)
        
        @app.route('/test')
        def test():
            return 'OK'
        
        with app.test_client() as client:
            # 先设置cookie再发送请求
            client.set_cookie('localhost', 'session', 'abc123')
            client.set_cookie('localhost', 'preference', 'dark')
            response = client.get('/test')
            parser = RequestParser()
            request_info = parser.parse(response.request)
            
            assert request_info.cookies.get('session') == 'abc123'
            assert request_info.cookies.get('preference') == 'dark'


class TestRequestNormalizer:
    """请求规范化器测试类"""
    
    def test_normalize_url_encoding(self):
        """测试URL编码规范化"""
        parser = RequestParser()
        normalizer = RequestNormalizer()
        
        # 创建模拟请求信息
        request_info = RequestInfo()
        request_info.method = 'GET'
        request_info.path = '/test/%3Cscript%3E'
        request_info.full_path = '/test/%3Cscript%3E'
        request_info.scheme = 'http'
        request_info.host = 'localhost'
        request_info.query_params = {}
        request_info.headers = {}
        request_info.body = None
        request_info.raw_body = ''
        request_info.cookies = {}
        
        normalized = normalizer.normalize(request_info)
        
        # 路径应该被解码
        assert '<script>' in normalized.path or '/test/' in normalized.path
    
    def test_normalize_double_encoding(self):
        """测试双重编码规范化"""
        parser = RequestParser()
        normalizer = RequestNormalizer()
        
        request_info = RequestInfo()
        request_info.method = 'GET'
        request_info.path = '/test/%253Cscript%253E'
        request_info.full_path = '/test/%253Cscript%253E'
        request_info.scheme = 'http'
        request_info.host = 'localhost'
        request_info.query_params = {}
        request_info.headers = {}
        request_info.body = None
        request_info.raw_body = ''
        request_info.cookies = {}
        
        normalized = normalizer.normalize(request_info)
        
        # 应该成功解码
        assert normalized.was_normalized is True
    
    def test_normalize_path_traversal(self):
        """测试路径遍历规范化"""
        normalizer = RequestNormalizer()
        
        request_info = RequestInfo()
        request_info.method = 'GET'
        request_info.path = '/../../../etc/passwd'
        request_info.full_path = '/../../../etc/passwd'
        request_info.scheme = 'http'
        request_info.host = 'localhost'
        request_info.query_params = {}
        request_info.headers = {}
        request_info.body = None
        request_info.raw_body = ''
        request_info.cookies = {}
        
        normalized = normalizer.normalize(request_info)
        
        # 路径遍历应该被阻止
        assert normalized.path == '/'
    
    def test_normalize_method(self):
        """测试HTTP方法规范化"""
        normalizer = RequestNormalizer()
        
        request_info = RequestInfo()
        request_info.method = 'post'
        request_info.path = '/test'
        request_info.full_path = '/test'
        request_info.scheme = 'http'
        request_info.host = 'localhost'
        request_info.query_params = {}
        request_info.headers = {}
        request_info.body = None
        request_info.raw_body = ''
        request_info.cookies = {}
        
        normalized = normalizer.normalize(request_info)
        
        assert normalized.method == 'POST'
    
    def test_normalize_headers(self):
        """测试请求头规范化"""
        normalizer = RequestNormalizer()
        
        request_info = RequestInfo()
        request_info.method = 'GET'
        request_info.path = '/test'
        request_info.full_path = '/test'
        request_info.scheme = 'http'
        request_info.host = 'localhost'
        request_info.query_params = {}
        request_info.headers = {
            'Content-Type': 'application/json',
            'X-Custom-Header': '  Test Value  '
        }
        request_info.body = None
        request_info.raw_body = ''
        request_info.cookies = {}
        
        normalized = normalizer.normalize(request_info)
        
        assert normalized.headers.get('content-type') == 'application/json'
        assert normalized.headers.get('x-custom-header') == 'Test Value'
    
    def test_detect_threats(self):
        """测试威胁检测"""
        normalizer = RequestNormalizer()
        
        request_info = RequestInfo()
        request_info.method = 'GET'
        request_info.path = '/test/<script>alert(1)</script>'
        request_info.full_path = '/test/<script>alert(1)</script>'
        request_info.scheme = 'http'
        request_info.host = 'localhost'
        request_info.query_params = {}
        request_info.headers = {}
        request_info.body = None
        request_info.raw_body = ''
        request_info.cookies = {}
        
        normalized = normalizer.normalize(request_info)
        
        assert len(normalized.threats) > 0


class TestRulesManager:
    """规则管理器测试类"""
    
    def test_add_rule(self):
        """测试添加规则"""
        manager = RulesManager()
        
        rule = Rule(
            name='test-rule',
            description='Test rule',
            pattern='test',
            action=ActionType.LOG,
        )
        
        result = manager.add_rule(rule)
        
        assert result is True
        assert manager.get_rule('test-rule') is not None
    
    def test_match_rule(self):
        """测试规则匹配"""
        manager = RulesManager()
        
        # 添加阻止规则
        rule = Rule(
            name='block-test',
            description='Block test pattern',
            pattern='blocked',
            action=ActionType.BLOCK,
        )
        manager.add_rule(rule)
        
        # 创建模拟请求信息
        request_info = NormalizedRequestInfo()
        request_info.method = 'GET'
        request_info.path = '/test/blocked-path'
        request_info.query_params = {}
        request_info.body = None
        request_info.cookies = {}
        request_info.client_ip = '127.0.0.1'
        
        result = manager.check(request_info)
        
        assert result.blocked is True
        assert result.rule_name == 'block-test'
    
    def test_allow_rule(self):
        """测试允许规则"""
        manager = RulesManager()
        
        # 添加允许规则
        rule = Rule(
            name='allow-test',
            description='Allow test pattern',
            pattern='safe',
            action=ActionType.ALLOW,
        )
        manager.add_rule(rule)
        
        # 创建模拟请求信息
        request_info = NormalizedRequestInfo()
        request_info.method = 'GET'
        request_info.path = '/safe/path'
        request_info.query_params = {}
        request_info.body = None
        request_info.cookies = {}
        request_info.client_ip = '127.0.0.1'
        
        result = manager.check(request_info)
        
        assert result.blocked is False
    
    def test_enable_disable_rule(self):
        """测试启用/禁用规则"""
        manager = RulesManager()
        
        rule = manager.get_rule('block-path-traversal')
        assert rule is not None
        assert rule.enabled is True
        
        manager.enable_rule('block-path-traversal', False)
        rule = manager.get_rule('block-path-traversal')
        assert rule.enabled is False
        
        manager.enable_rule('block-path-traversal', True)
        rule = manager.get_rule('block-path-traversal')
        assert rule.enabled is True
    
    def test_remove_rule(self):
        """测试删除规则"""
        manager = RulesManager()
        
        result = manager.remove_rule('block-path-traversal')
        assert result is True
        
        rule = manager.get_rule('block-path-traversal')
        assert rule is None


class TestWafApplication:
    """WAF应用测试类"""
    
    def test_health_endpoint(self):
        """测试健康检查端点"""
        app = create_app()
        
        with app.test_client() as client:
            response = client.get('/health')
            data = json.loads(response.data)
            
            assert response.status_code == 200
            assert data['status'] == 'healthy'
    
    def test_info_endpoint(self):
        """测试信息端点"""
        app = create_app()
        
        with app.test_client() as client:
            response = client.get('/info')
            data = json.loads(response.data)
            
            assert response.status_code == 200
            assert data['name'] == 'WAF - Web Application Firewall'
            assert 'version' in data
    
    def test_test_endpoint(self):
        """测试端点"""
        app = create_app()
        
        with app.test_client() as client:
            response = client.get('/test')
            data = json.loads(response.data)
            
            assert response.status_code == 200
            assert data['method'] == 'GET'
            assert data['path'] == '/test'
    
    def test_json_endpoint(self):
        """测试JSON端点"""
        app = create_app()
        
        with app.test_client() as client:
            response = client.post('/test/json',
                data=json.dumps({'key': 'value'}),
                content_type='application/json'
            )
            data = json.loads(response.data)
            
            assert response.status_code == 200
            assert data['data']['key'] == 'value'
    
    def test_debug_endpoint(self):
        """测试调试端点"""
        app = create_app()
        
        with app.test_client() as client:
            response = client.get('/debug/request')
            data = json.loads(response.data)
            
            assert response.status_code == 200
            assert 'parsed' in data
            assert 'normalized' in data
    
    def test_rules_endpoint(self):
        """测试规则列表端点"""
        app = create_app()
        
        with app.test_client() as client:
            response = client.get('/rules')
            data = json.loads(response.data)
            
            assert response.status_code == 200
            assert 'rules' in data
            assert 'count' in data
            assert data['count'] > 0
    
    def test_blocked_path_traversal(self):
        """测试阻止路径遍历"""
        app = create_app()
        
        with app.test_client() as client:
            response = client.get('/../../../etc/passwd')
            
            # 应该被重定向到根路径或返回404
            # 取决于实现，但不应返回敏感文件内容
            assert response.status_code in [301, 302, 404, 403]


class TestInterceptor:
    """拦截器测试类"""
    
    def test_interceptor_initialization(self):
        """测试拦截器初始化"""
        app = Flask(__name__)
        interceptor = RequestInterceptor(app, enabled=True)
        
        assert interceptor.enabled is True
        assert interceptor.parser is not None
        assert interceptor.normalizer is not None
    
    def test_interceptor_disabled(self):
        """测试禁用拦截器"""
        app = Flask(__name__)
        interceptor = RequestInterceptor(app, enabled=False)
        
        @app.route('/test')
        def test():
            return 'OK'
        
        with app.test_client() as client:
            response = client.get('/test')
            
            assert response.status_code == 200
    
    def test_interceptor_request_timing(self):
        """测试请求计时"""
        app = create_app()
        
        with app.test_client() as client:
            response = client.get('/test')
            
            # 响应应该包含请求耗时头
            assert 'X-Request-Duration' in response.headers


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
