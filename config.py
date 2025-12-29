# -*- coding: utf-8 -*-
"""
WAF项目全局配置文件
用于管理应用的各种配置参数
"""

import os
import sys

# ==================== 应用基础配置 ====================

# DEBUG模式开关（开发时设置为True，生产环境设置为False）
DEBUG = True

# Flask应用监听地址（0.0.0.0表示可以从任何IP访问）
HOST = '0.0.0.0'

# Flask应用监听端口
PORT = 5000

# ==================== 日志配置 ====================

# 日志级别：DEBUG/INFO/WARNING/ERROR
LOG_LEVEL = 'INFO'

# 日志文件存储目录（相对路径，相对于项目根目录）
LOG_DIR = './logs'

# 日志文件名格式
LOG_FILE = 'waf_app.log'

# ==================== 请求配置 ====================

# 请求体最大大小限制（默认16MB，用于防止大文件上传攻击）
MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 * 1024 * 1024 = 16777216 bytes

# ==================== 虚拟环境配置 ====================

# 自动检测并识别虚拟环境路径
# 如果当前目录存在venv文件夹，则识别为虚拟环境
VENV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'venv')

def is_virtual_environment():
    """
    检测是否在虚拟环境中运行
    
    Returns:
        bool: 如果在虚拟环境中返回True，否则返回False
    """
    # 检查是否在虚拟环境中（通过sys.prefix判断）
    if hasattr(sys, 'real_prefix'):
        # 旧版virtualenv
        return True
    elif sys.base_prefix != sys.prefix:
        # 新版virtualenv/venv
        return True
    return False

# ==================== 安全配置 ====================

# 允许的HTTP方法
ALLOWED_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS']

# 响应安全头配置
SECURITY_HEADERS = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'X-XSS-Protection': '1; mode=block'
}

# ==================== 文件路径配置 ====================

# 规则库目录
RULES_DIR = './src/rules'

# 临时文件目录
TEMP_DIR = './tmp'

# 确保必要的目录存在
def ensure_directories():
    """
    确保日志和临时目录存在
    """
    import os
    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(TEMP_DIR, exist_ok=True)
