"""
请求规范化模块

提供HTTP请求数据的规范化功能，包括：
- URL编码规范化（处理双重编码、Unicode等）
- 大小写规范化
- 空白字符处理
- 特殊字符处理

返回规范化后的请求数据。
"""

import re
import unicodedata
from urllib.parse import quote, unquote, urlparse
from typing import Dict, Any, List, Optional
from .parser import RequestInfo


class RequestNormalizer:
    """
    请求规范化器
    
    用于规范化HTTP请求数据，处理各种编码和格式问题。
    
    Example:
        normalizer = RequestNormalizer()
        normalized = normalizer.normalize(request_info)
    """
    
    # 危险字符模式
    DANGEROUS_PATTERNS = [
        r'\.\./',           # 路径遍历
        r'<script',         # XSS
        r'document\.cookie', # Cookie访问
        r'union\s+select',   # SQL注入
        r'exec\s*\(',        # 命令注入
    ]
    
    # URL编码正则
    URL_ENCODED_PATTERN = re.compile(r'%[0-9A-Fa-f]{2}')
    
    # 双重编码模式
    DOUBLE_ENCODED_PATTERN = re.compile(r'%25[0-9A-Fa-f]{2}')
    
    def __init__(self, strict_mode: bool = False):
        """
        初始化请求规范化器
        
        Args:
            strict_mode: 是否启用严格模式（更激进的规范化）
        """
        self.strict_mode = strict_mode
        self.dangerous_patterns = [re.compile(p, re.IGNORECASE) for p in self.DANGEROUS_PATTERNS]
    
    def normalize(self, request_info: RequestInfo) -> 'NormalizedRequestInfo':
        """
        规范化请求信息
        
        Args:
            request_info: 原始RequestInfo对象
            
        Returns:
            规范化后的NormalizedRequestInfo对象
        """
        normalized = NormalizedRequestInfo()
        
        # 规范化基本信息
        normalized.method = self._normalize_method(request_info.method)
        normalized.path = self._normalize_path(request_info.path)
        normalized.full_path = self._normalize_path(request_info.full_path)
        normalized.scheme = self._normalize_scheme(request_info.scheme)
        normalized.host = self._normalize_host(request_info.host)
        
        # 规范化查询参数
        normalized.query_params = self._normalize_query_params(request_info.query_params)
        
        # 规范化请求头
        normalized.headers = self._normalize_headers(request_info.headers)
        
        # 规范化请求体
        normalized.body = self._normalize_body(request_info.body, request_info.content_type)
        normalized.raw_body = self._normalize_text(request_info.raw_body)
        
        # 规范化Cookie
        normalized.cookies = self._normalize_cookies(request_info.cookies)
        
        # 规范化客户端IP
        normalized.client_ip = self._normalize_ip(request_info.client_ip)
        
        # 规范化URL
        normalized.url = self._normalize_url(request_info)
        
        # 检测潜在威胁
        normalized.threats = self._detect_threats(request_info)
        
        # 标记是否规范化过
        normalized.was_normalized = self._check_if_normalized(request_info)
        
        return normalized
    
    def _normalize_method(self, method: str) -> str:
        """
        规范化HTTP方法（大写）
        
        Args:
            method: HTTP方法
            
        Returns:
            规范化后的方法
        """
        return method.upper() if method else ''
    
    def _normalize_path(self, path: str) -> str:
        """
        规范化请求路径
        
        处理：
        - URL解码
        - 移除多余斜杠
        - 处理路径遍历
        - 移除异常字符
        
        Args:
            path: 原始路径
            
        Returns:
            规范化后的路径
        """
        if not path:
            return '/'
        
        # URL解码（处理双重编码）
        decoded = self._decode_path(path)
        
        # 规范化Unicode
        normalized = unicodedata.normalize('NFKD', decoded)
        
        # 移除多余斜杠
        normalized = re.sub(r'/+', '/', normalized)
        
        # 移除路径末尾斜杠（首页除外）
        if normalized != '/' and normalized.endswith('/'):
            normalized = normalized.rstrip('/')
        
        # 阻止路径遍历攻击
        normalized = self._prevent_path_traversal(normalized)
        
        # 移除控制字符
        normalized = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', normalized)
        
        return normalized
    
    def _decode_path(self, path: str) -> str:
        """
        解码URL路径（处理双重编码）
        
        Args:
            path: URL路径
            
        Returns:
            解码后的路径
        """
        if not path:
            return path
        
        result = path
        
        # 循环解码直到没有编码为止
        max_iterations = 5
        for _ in range(max_iterations):
            decoded = unquote(result)
            if decoded == result:
                break
            result = decoded
        
        return result
    
    def _prevent_path_traversal(self, path: str) -> str:
        """
        防止路径遍历攻击
        
        Args:
            path: 路径
            
        Returns:
            安全的路径
        """
        # 阻止明显的路径遍历
        if '../' in path or path.startswith('..'):
            return '/'  # 阻止并重置为根路径
        
        # 阻止绝对路径遍历
        if '/etc/passwd' in path or '/etc/shadow' in path:
            return '/'
        
        # 阻止Windows路径遍历
        if '..\\' in path or path.startswith('..\\'):
            return '/'
        
        return path
    
    def _normalize_scheme(self, scheme: str) -> str:
        """
        规范化URL方案
        
        Args:
            scheme: URL方案
            
        Returns:
            规范化后的方案
        """
        scheme = scheme.lower() if scheme else 'http'
        if scheme not in ('http', 'https'):
            scheme = 'http'
        return scheme
    
    def _normalize_host(self, host: str) -> str:
        """
        规范化主机名
        
        Args:
            host: 主机名
            
        Returns:
            规范化后的主机名
        """
        if not host:
            return ''
        
        # 移除端口
        if ':' in host:
            host = host.split(':')[0]
        
        # 转换为小写
        host = host.lower()
        
        # 移除空白字符
        host = host.strip()
        
        return host
    
    def _normalize_query_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        规范化查询参数
        
        Args:
            params: 原始查询参数
            
        Returns:
            规范化后的查询参数
        """
        if not params:
            return {}
        
        normalized = {}
        for key, value in params.items():
            # 规范化键名
            norm_key = self._normalize_text(str(key))
            
            # 规范化值
            if isinstance(value, list):
                norm_value = [self._normalize_text(str(v)) for v in value]
            else:
                norm_value = self._normalize_text(str(value))
            
            # 移除空键
            if norm_key:
                normalized[norm_key] = norm_value
        
        return normalized
    
    def _normalize_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        """
        规范化请求头
        
        Args:
            headers: 原始请求头
            
        Returns:
            规范化后的请求头
        """
        if not headers:
            return {}
        
        normalized = {}
        for key, value in headers.items():
            # 规范化键名（HTTP头不区分大小写，统一小写）
            norm_key = key.lower().strip()
            
            # 规范化值
            norm_value = self._normalize_text(value)
            
            normalized[norm_key] = norm_value
        
        return normalized
    
    def _normalize_body(self, body: Any, content_type: str) -> Any:
        """
        规范化请求体
        
        Args:
            body: 原始请求体
            content_type: Content-Type
            
        Returns:
            规范化后的请求体
        """
        if body is None:
            return None
        
        if isinstance(body, dict):
            # JSON对象，递归规范化
            return self._normalize_dict(body)
        elif isinstance(body, list):
            # 数组，递归规范化
            return [self._normalize_dict(item) if isinstance(item, dict) else self._normalize_text(str(item)) for item in body]
        elif isinstance(body, str):
            return self._normalize_text(body)
        else:
            return body
    
    def _normalize_dict(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        递归规范化字典
        
        Args:
            data: 字典数据
            
        Returns:
            规范化后的字典
        """
        normalized = {}
        for key, value in data.items():
            norm_key = self._normalize_text(str(key))
            
            if isinstance(value, dict):
                norm_value = self._normalize_dict(value)
            elif isinstance(value, list):
                norm_value = [self._normalize_dict(item) if isinstance(item, dict) else self._normalize_text(str(item)) for item in value]
            else:
                norm_value = self._normalize_text(str(value))
            
            if norm_key:
                normalized[norm_key] = norm_value
        
        return normalized
    
    def _normalize_text(self, text: str) -> str:
        """
        规范化文本
        
        处理：
        - URL解码
        - Unicode规范化
        - 空白字符处理
        - 控制字符移除
        
        Args:
            text: 原始文本
            
        Returns:
            规范化后的文本
        """
        if not text:
            return ''
        
        # URL解码
        decoded = self._decode_text(text)
        
        # Unicode规范化
        normalized = unicodedata.normalize('NFKD', decoded)
        
        # 移除零宽字符
        normalized = re.sub(r'[\u200b-\u200d\ufeff]', '', normalized)
        
        # 规范化空白字符
        normalized = re.sub(r'\s+', ' ', normalized)
        
        # 移除首尾空白
        normalized = normalized.strip()
        
        # 移除控制字符
        normalized = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', normalized)
        
        return normalized
    
    def _decode_text(self, text: str) -> str:
        """
        解码文本中的URL编码
        
        Args:
            text: 文本
            
        Returns:
            解码后的文本
        """
        if not text:
            return text
        
        result = text
        
        # 循环解码
        max_iterations = 3
        for _ in range(max_iterations):
            decoded = unquote(result)
            if decoded == result:
                break
            result = decoded
        
        return result
    
    def _normalize_cookies(self, cookies: Dict[str, str]) -> Dict[str, str]:
        """
        规范化Cookie
        
        Args:
            cookies: 原始Cookie字典
            
        Returns:
            规范化后的Cookie
        """
        if not cookies:
            return {}
        
        normalized = {}
        for key, value in cookies.items():
            norm_key = self._normalize_text(key)
            norm_value = self._normalize_text(value)
            normalized[norm_key] = norm_value
        
        return normalized
    
    def _normalize_ip(self, ip: str) -> str:
        """
        规范化IP地址
        
        Args:
            ip: 原始IP
            
        Returns:
            规范化后的IP
        """
        if not ip:
            return '0.0.0.0'
        
        # 移除空白
        ip = ip.strip()
        
        # 验证IP格式（简化）
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$'
        if not re.match(ip_pattern, ip):
            return '0.0.0.0'
        
        return ip
    
    def _normalize_url(self, request_info: RequestInfo) -> str:
        """
        规范化完整URL
        
        Args:
            request_info: 请求信息
            
        Returns:
            规范化后的URL
        """
        scheme = self._normalize_scheme(request_info.scheme)
        host = self._normalize_host(request_info.host)
        path = self._normalize_path(request_info.path)
        
        return f"{scheme}://{host}{path}"
    
    def _detect_threats(self, request_info: RequestInfo) -> List[Dict[str, Any]]:
        """
        检测潜在威胁
        
        Args:
            request_info: 请求信息
            
        Returns:
            检测到的威胁列表
        """
        threats = []
        
        # 检测路径中的威胁
        if request_info.path:
            for pattern in self.dangerous_patterns:
                if pattern.search(request_info.path):
                    threats.append({
                        'type': 'path_threat',
                        'pattern': pattern.pattern,
                        'location': 'path',
                    })
        
        # 检测查询参数中的威胁
        for key, value in request_info.query_params.items():
            key_str = str(key)
            value_str = str(value)
            
            for pattern in self.dangerous_patterns:
                if pattern.search(key_str) or pattern.search(value_str):
                    threats.append({
                        'type': 'query_threat',
                        'pattern': pattern.pattern,
                        'location': 'query',
                    })
        
        # 检测请求体中的威胁
        if request_info.body and isinstance(request_info.body, dict):
            body_str = str(request_info.body)
            for pattern in self.dangerous_patterns:
                if pattern.search(body_str):
                    threats.append({
                        'type': 'body_threat',
                        'pattern': pattern.pattern,
                        'location': 'body',
                    })
        
        return threats
    
    def _check_if_normalized(self, request_info: RequestInfo) -> bool:
        """
        检查请求是否需要规范化
        
        Args:
            request_info: 请求信息
            
        Returns:
            是否进行了规范化
        """
        # 检查路径是否包含编码
        if self.URL_ENCODED_PATTERN.search(request_info.path):
            return True
        
        # 检查是否有双重编码
        if self.DOUBLE_ENCODED_PATTERN.search(request_info.full_path):
            return True
        
        return False


class NormalizedRequestInfo:
    """
    规范化后的请求信息对象
    
    继承自RequestInfo，包含规范化相关的信息。
    
    Attributes:
        url: 规范化后的完整URL
        threats: 检测到的威胁列表
        was_normalized: 是否进行了规范化
    """
    
    def __init__(self):
        self.method: str = ''
        self.path: str = ''
        self.full_path: str = ''
        self.query_params: Dict[str, Any] = {}
        self.headers: Dict[str, str] = {}
        self.body: Any = None
        self.raw_body: str = ''
        self.cookies: Dict[str, str] = {}
        self.client_ip: str = ''
        self.scheme: str = 'http'
        self.host: str = ''
        self.url: str = ''
        self.threats: List[Dict[str, Any]] = []
        self.was_normalized: bool = False
    
    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典
        
        Returns:
            包含所有信息的字典
        """
        return {
            'method': self.method,
            'path': self.path,
            'full_path': self.full_path,
            'query_params': self.query_params,
            'headers': self.headers,
            'body': self.body,
            'cookies': self.cookies,
            'client_ip': self.client_ip,
            'scheme': self.scheme,
            'host': self.host,
            'url': self.url,
            'threats': self.threats,
            'was_normalized': self.was_normalized,
        }
    
    def has_threats(self) -> bool:
        """
        检查是否存在威胁
        
        Returns:
            是否存在威胁
        """
        return len(self.threats) > 0
    
    def get_threat_summary(self) -> str:
        """
        获取威胁摘要
        
        Returns:
            威胁摘要字符串
        """
        if not self.threats:
            return 'No threats detected'
        
        threat_types = set(t['type'] for t in self.threats)
        return f"Threats detected: {', '.join(threat_types)}"
