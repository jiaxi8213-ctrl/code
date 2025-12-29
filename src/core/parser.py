"""
请求解析模块

提供HTTP请求的解析功能，包括：
- URL解析（路径、查询参数、fragment）
- Headers解析（HTTP头信息、Content-Type识别）
- Body解析（JSON、Form、XML等多种格式）
- Cookie解析
- IP识别（支持代理头）

返回统一的RequestInfo对象。
"""

import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any, Union
from urllib.parse import urlparse, parse_qs, unquote, unquote_plus
from flask import Request


@dataclass
class RequestInfo:
    """
    统一的请求信息对象
    
    包含解析后的所有请求信息。
    
    Attributes:
        method: HTTP方法
        path: 请求路径（不含查询参数）
        full_path: 完整路径（含查询参数）
        query_string: 查询参数字符串
        query_params: 解析后的查询参数字典
        headers: HTTP请求头
        content_type: Content-Type头
        content_length: 内容长度
        body: 解析后的请求体
        raw_body: 原始请求体
        cookies: 解析后的Cookie字典
        client_ip: 客户端IP地址
        is_json: 是否为JSON请求
        is_form: 是否为表单请求
        is_xml: 是否为XML请求
        scheme: URL方案（http/https）
        host: 主机名
        user_agent: User-Agent头
        referer: Referer头
        accept: Accept头
        raw_data: 原始请求数据的字典表示
    """
    method: str = ''
    path: str = ''
    full_path: str = ''
    query_string: str = ''
    query_params: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    content_type: str = ''
    content_length: int = 0
    body: Any = None
    raw_body: str = ''
    cookies: Dict[str, str] = field(default_factory=dict)
    client_ip: str = ''
    is_json: bool = False
    is_form: bool = False
    is_xml: bool = False
    scheme: str = 'http'
    host: str = ''
    user_agent: str = ''
    referer: str = ''
    accept: str = ''
    raw_data: Dict[str, Any] = field(default_factory=dict)
    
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
            'query_string': self.query_string,
            'query_params': self.query_params,
            'headers': self.headers,
            'content_type': self.content_type,
            'content_length': self.content_length,
            'body': self.body,
            'cookies': self.cookies,
            'client_ip': self.client_ip,
            'is_json': self.is_json,
            'is_form': self.is_form,
            'is_xml': self.is_xml,
            'scheme': self.scheme,
            'host': self.host,
            'user_agent': self.user_agent,
            'referer': self.referer,
            'accept': self.accept,
        }


class RequestParser:
    """
    请求解析器
    
    用于解析Flask请求对象，提取所有相关信息。
    
    Example:
        parser = RequestParser()
        request_info = parser.parse(request)
        print(request_info.path)
        print(request_info.client_ip)
    """
    
    # Content-Type映射
    CONTENT_TYPE_MAP = {
        'application/json': 'json',
        'application/xml': 'xml',
        'text/xml': 'xml',
        'application/x-www-form-urlencoded': 'form',
        'multipart/form-data': 'multipart',
        'text/plain': 'text',
        'text/html': 'html',
    }
    
    def __init__(self, max_body_size: int = 1048576):
        """
        初始化请求解析器
        
        Args:
            max_body_size: 最大请求体大小（字节）
        """
        self.max_body_size = max_body_size
    
    def parse(self, request: Request) -> RequestInfo:
        """
        解析Flask请求对象
        
        Args:
            request: Flask请求对象
            
        Returns:
            RequestInfo对象，包含所有解析结果
        """
        info = RequestInfo()
        
        # 解析基本请求信息
        info.method = request.method
        info.path = request.path
        info.full_path = request.full_path if request.query_string else request.path
        info.query_string = request.query_string.decode('utf-8') if request.query_string else ''
        info.scheme = request.scheme
        info.host = request.host
        
        # 解析查询参数
        info.query_params = self._parse_query_params(info.query_string)
        
        # 解析请求头
        info.headers = self._parse_headers(request)
        info.content_type = info.headers.get('Content-Type', '')
        info.content_length = int(request.content_length or 0)
        info.user_agent = info.headers.get('User-Agent', '')
        info.referer = info.headers.get('Referer', '')
        info.accept = info.headers.get('Accept', '')
        
        # 解析请求体
        info.raw_body = self._get_raw_body(request)
        info.body, info.is_json, info.is_form, info.is_xml = self._parse_body(
            info.raw_body, info.content_type
        )
        
        # 解析Cookie
        info.cookies = self._parse_cookies(request)
        
        # 识别客户端IP
        info.client_ip = self._get_client_ip(request, info.headers)
        
        # 构建原始数据字典
        info.raw_data = self._build_raw_data(info)
        
        return info
    
    def _parse_query_params(self, query_string: str) -> Dict[str, Any]:
        """
        解析查询参数
        
        Args:
            query_string: 查询参数字符串
            
        Returns:
            解析后的参数字典
        """
        if not query_string:
            return {}
        
        try:
            parsed = parse_qs(query_string, keep_blank_values=True)
            # 将列表值转换为单个值（如果只有一个值）
            result = {}
            for key, values in parsed.items():
                if len(values) == 1:
                    result[key] = values[0]
                else:
                    result[key] = values
            return result
        except Exception:
            return {}
    
    def _parse_headers(self, request: Request) -> Dict[str, str]:
        """
        解析HTTP请求头
        
        Args:
            request: Flask请求对象
            
        Returns:
            请求头字典（键为小写）
        """
        headers = {}
        for key, value in request.headers:
            headers[key.lower()] = value
        return headers
    
    def _get_raw_body(self, request: Request) -> str:
        """
        获取原始请求体
        
        Args:
            request: Flask请求对象
            
        Returns:
            原始请求体字符串
        """
        try:
            if request.content_length and request.content_length > 0:
                if request.content_length > self.max_body_size:
                    return ''
                body = request.get_data(as_text=True)
                return body if body else ''
        except Exception:
            pass
        return ''
    
    def _parse_body(self, raw_body: str, content_type: str) -> tuple:
        """
        解析请求体
        
        Args:
            raw_body: 原始请求体字符串
            content_type: Content-Type头
            
        Returns:
            (解析后的body, is_json, is_form, is_xml) 元组
        """
        if not raw_body:
            return None, False, False, False
        
        # 获取内容类型（不含charset等）
        base_content_type = content_type.split(';')[0].strip().lower()
        
        # 根据Content-Type解析
        if base_content_type in ('application/json', 'text/json'):
            return self._parse_json_body(raw_body)
        elif base_content_type in ('application/xml', 'text/xml', 'text/html'):
            return self._parse_xml_body(raw_body)
        elif base_content_type in ('application/x-www-form-urlencoded',):
            return self._parse_form_body(raw_body), False, True, False
        else:
            # 尝试自动检测
            return self._auto_parse_body(raw_body)
    
    def _parse_json_body(self, raw_body: str) -> tuple:
        """
        解析JSON请求体
        
        Args:
            raw_body: 原始请求体
            
        Returns:
            (body, True, False, False)
        """
        try:
            body = json.loads(raw_body)
            return body, True, False, False
        except (json.JSONDecodeError, UnicodeDecodeError):
            return raw_body, True, False, False
    
    def _parse_xml_body(self, raw_body: str) -> tuple:
        """
        解析XML请求体
        
        Args:
            raw_body: 原始请求体
            
        Returns:
            (body, False, False, True)
        """
        # 简单检查是否为有效的XML
        if raw_body.strip().startswith('<?xml') or raw_body.strip().startswith('<'):
            try:
                # 尝试使用ElementTree解析
                import xml.etree.ElementTree as ET
                ET.fromstring(raw_body.encode())
                return raw_body, False, False, True
            except Exception:
                pass
        return raw_body, False, False, True
    
    def _parse_form_body(self, raw_body: str) -> Dict[str, Any]:
        """
        解析表单请求体
        
        Args:
            raw_body: 原始请求体
            
        Returns:
            解析后的表单字典
        """
        try:
            parsed = parse_qs(raw_body, keep_blank_values=True)
            result = {}
            for key, values in parsed.items():
                if len(values) == 1:
                    result[key] = values[0]
                else:
                    result[key] = values
            return result
        except Exception:
            return {}
    
    def _auto_parse_body(self, raw_body: str) -> tuple:
        """
        自动解析请求体
        
        尝试检测格式并解析
        
        Args:
            raw_body: 原始请求体
            
        Returns:
            (body, is_json, is_form, is_xml) 元组
        """
        if not raw_body:
            return None, False, False, False
        
        # 尝试JSON
        if raw_body.strip().startswith('{') or raw_body.strip().startswith('['):
            try:
                body = json.loads(raw_body)
                return body, True, False, False
            except json.JSONDecodeError:
                pass
        
        # 尝试XML
        if raw_body.strip().startswith('<?xml') or raw_body.strip().startswith('<'):
            try:
                import xml.etree.ElementTree as ET
                ET.fromstring(raw_body.encode())
                return raw_body, False, False, True
            except Exception:
                pass
        
        return raw_body, False, False, False
    
    def _parse_cookies(self, request: Request) -> Dict[str, str]:
        """
        解析Cookie
        
        Args:
            request: Flask请求对象
            
        Returns:
            Cookie字典
        """
        cookies = {}
        for key, value in request.cookies.items():
            cookies[key] = value
        return cookies
    
    def _get_client_ip(self, request: Request, headers: Dict[str, str]) -> str:
        """
        识别真实客户端IP
        
        支持以下代理头：
        - X-Forwarded-For
        - X-Real-IP
        - Proxy-Client-IP
        - WL-Proxy-Client-IP
        
        Args:
            request: Flask请求对象
            headers: 请求头字典
            
        Returns:
            客户端IP地址
        """
        # 直接从request.remote_addr获取
        if request.remote_addr:
            remote_addr = request.remote_addr
            
            # 检查X-Forwarded-For头
            x_forwarded_for = headers.get('x-forwarded-for', '')
            if x_forwarded_for:
                # X-Forwarded-For格式: client, proxy1, proxy2
                ips = [ip.strip() for ip in x_forwarded_for.split(',')]
                # 考虑可信代理数量
                if len(ips) >= 1:
                    # 取第一个非私有IP
                    for ip in ips:
                        if not self._is_private_ip(ip):
                            return ip
                    return ips[0]  # 所有都是私有IP，返回第一个
            
            # 检查X-Real-IP头
            x_real_ip = headers.get('x-real-ip', '')
            if x_real_ip:
                return x_real_ip.strip()
            
            return remote_addr
        
        return '0.0.0.0'
    
    def _is_private_ip(self, ip: str) -> bool:
        """
        检查是否为私有IP地址
        
        Args:
            ip: IP地址字符串
            
        Returns:
            是否为私有IP
        """
        # 简化的私有IP检查
        private_prefixes = ['10.', '172.16.', '172.17.', '172.18.', '172.19.',
                           '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
                           '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                           '172.30.', '172.31.', '192.168.', '127.']
        
        for prefix in private_prefixes:
            if ip.startswith(prefix):
                return True
        return False
    
    def _build_raw_data(self, info: RequestInfo) -> Dict[str, Any]:
        """
        构建原始请求数据字典
        
        Args:
            info: RequestInfo对象
            
        Returns:
            原始数据字典
        """
        return {
            'method': info.method,
            'path': info.path,
            'query': info.query_params,
            'headers': info.headers,
            'body': info.body,
            'cookies': info.cookies,
            'ip': info.client_ip,
            'user_agent': info.user_agent,
            'referer': info.referer,
        }
