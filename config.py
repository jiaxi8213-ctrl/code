"""
WAF全局配置文件
包含所有可配置的参数和常量
"""

import os
from pathlib import Path


class Config:
    """WAF全局配置类"""

    # ==================== 应用基础配置 ====================
    APP_NAME = "LightWAF"
    APP_VERSION = "1.0.0"
    
    # Flask应用配置
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production")
    DEBUG = os.getenv("DEBUG", "true").lower() == "true"
    TESTING = os.getenv("TESTING", "false").lower() == "true"
    
    # 服务端口配置
    HOST = os.getenv("HOST", "0.0.0.0")
    PORT = int(os.getenv("PORT", 5000))
    
    # ==================== 日志配置 ====================
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
    LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    
    # 日志文件路径
    LOG_DIR = Path(__file__).parent / "logs"
    LOG_FILE = LOG_DIR / "waf.log"
    
    # ==================== WAF核心配置 ====================
    
    # 请求大小限制（字节）
    MAX_CONTENT_LENGTH = int(os.getenv("MAX_CONTENT_LENGTH", 16 * 1024 * 1024))  # 16MB
    
    # IP识别配置
    TRUSTED_PROXIES = ["127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    
    # 代理头标识（按优先级排序）
    PROXY_HEADERS = [
        "X-Forwarded-For",
        "X-Real-IP",
        "CF-Connecting-IP",  # Cloudflare
        "True-Client-IP",    # Akamai
    ]
    
    # ==================== 规则引擎配置 ====================
    
    # 规则存储方式: "memory" 或 "file"
    RULES_STORAGE = os.getenv("RULES_STORAGE", "memory")
    
    # 规则文件路径（当使用file存储时）
    RULES_FILE = Path(__file__).parent / "rules" / "rules.json"
    
    # 默认规则处理方式: "allow", "block", "log"
    DEFAULT_ACTION = "allow"
    
    # 阻止响应配置
    BLOCK_STATUS_CODE = 403
    BLOCK_RESPONSE_MESSAGE = "Access Denied by LightWAF"
    
    # ==================== 请求解析配置 ====================
    
    # 支持的Content-Type
    SUPPORTED_CONTENT_TYPES = [
        "application/json",
        "application/xml",
        "application/x-www-form-urlencoded",
        "multipart/form-data",
        "text/plain",
        "text/html",
        "text/xml",
    ]
    
    # URL最大长度
    MAX_URL_LENGTH = 2048
    
    # 请求头最大数量
    MAX_HEADERS_COUNT = 100
    
    # ==================== 规范化配置 ====================
    
    # 规范化选项
    NORMALIZE_URL = True
    NORMALIZE_CASE = True
    NORMALIZE_WHITESPACE = True
    NORMALIZE_SPECIAL_CHARS = True
    
    # ==================== 安全配置 ====================
    
    # 允许的HTTP方法
    ALLOWED_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
    
    # 排除的路径（不进行WAF检查）
    EXCLUDE_PATHS = [
        "/health",
        "/ping",
        "/favicon.ico",
    ]


# 便捷访问配置的单例
config = Config()
