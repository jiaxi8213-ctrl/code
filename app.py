# -*- coding: utf-8 -*-
"""
WAF Flask主应用
Web Application Firewall - 轻量级Web应用防火墙
"""

from flask import Flask, jsonify, request, render_template_string
from config import (
    DEBUG, HOST, PORT, LOG_LEVEL, LOG_DIR, 
    MAX_CONTENT_LENGTH, SECURITY_HEADERS
)

import logging
import os
import sys
from datetime import datetime

# ==================== 应用初始化 ====================

# 创建Flask应用实例
app = Flask(__name__)

# 从config.py加载配置
app.config['DEBUG'] = DEBUG
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH

# 配置日志
def setup_logging():
    """
    配置日志系统
    """
    # 确保日志目录存在
    os.makedirs(LOG_DIR, exist_ok=True)
    
    # 创建日志格式
    log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    
    # 配置日志文件处理器
    log_file = os.path.join(LOG_DIR, 'waf_app.log')
    file_handler = logging.FileHandler(log_file, encoding='utf-8')
    file_handler.setLevel(getattr(logging, LOG_LEVEL))
    file_handler.setFormatter(logging.Formatter(log_format))
    
    # 配置控制台处理器
    console_handler = logging.StreamHandler()
    console_handler.setLevel(getattr(logging, LOG_LEVEL))
    console_handler.setFormatter(logging.Formatter(log_format))
    
    # 获取根日志器并添加处理器
    logger = logging.getLogger(__name__)
    logger.setLevel(getattr(logging, LOG_LEVEL))
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    return logger

# 初始化日志系统
logger = setup_logging()

# ==================== 基础路由 ====================

@app.route('/health', methods=['GET'])
def health_check():
    """
    健康检查路由
    用于负载均衡器或监控系统检测应用状态
    
    Returns:
        JSON: {"status": "ok"}
    """
    logger.info('健康检查请求')
    return jsonify({
        'status': 'ok',
        'timestamp': datetime.now().isoformat()
    })


@app.route('/', methods=['GET'])
def index():
    """
    主页路由
    返回简单的欢迎信息
    
    Returns:
        str: 欢迎页面HTML
    """
    logger.info('访问主页')
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>WAF 应用</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; }
            h1 { color: #333; }
            .info { background: #f0f0f0; padding: 20px; border-radius: 5px; }
        </style>
    </head>
    <body>
        <h1>🛡️ WAF 应用启动成功</h1>
        <div class="info">
            <p><strong>Python轻量级Web应用防火墙</strong></p>
            <p>当前状态: <span style="color: green;">运行中</span></p>
            <p>版本: 1.0.0</p>
            <p>健康检查: <a href="/health">/health</a></p>
        </div>
    </body>
    </html>
    '''


@app.route('/test', methods=['POST'])
def test_route():
    """
    测试路由
    接收JSON请求并返回echo响应
    
    Returns:
        JSON: 包含原始请求数据的echo响应
    """
    logger.info('测试路由请求')
    
    # 检查请求内容类型
    if not request.is_json:
        logger.warning('非JSON请求到达测试路由')
        return jsonify({
            'error': '请求必须为JSON格式',
            'message': '请设置 Content-Type: application/json'
        }), 400
    
    # 获取JSON数据
    data = request.get_json()
    
    logger.debug(f'收到测试数据: {data}')
    
    # 返回echo响应
    return jsonify({
        'message': '测试路由响应',
        'received': data,
        'timestamp': datetime.now().isoformat()
    })

# ==================== 错误处理 ====================

@app.errorhandler(404)
def page_not_found(error):
    """
    404错误处理
    页面不存在时的响应
    
    Args:
        error: 错误对象
    
    Returns:
        HTML: 404错误页面
    """
    logger.warning(f'404错误: {request.url}')
    return render_template_string('''
    <!DOCTYPE html>
    <html>
    <head>
        <title>404 - 页面不存在</title>
        <style>
            body { font-family: Arial, sans-serif; text-align: center; margin: 50px; }
            h1 { color: #666; }
            .error { color: red; }
        </style>
    </head>
    <body>
        <h1>404 - 页面不存在</h1>
        <p class="error">您请求的页面不存在</p>
        <p><a href="/">返回首页</a></p>
    </body>
    </html>
    '''), 404


@app.errorhandler(500)
def internal_server_error(error):
    """
    500错误处理
    服务器内部错误时的响应
    
    Args:
        error: 错误对象
    
    Returns:
        JSON: 错误信息JSON
    """
    logger.error(f'500错误: {str(error)}', exc_info=True)
    return jsonify({
        'error': '服务器内部错误',
        'message': '抱歉，服务器发生了内部错误',
        'status': 500
    }), 500


@app.errorhandler(413)
def request_entity_too_large(error):
    """
    413错误处理
    请求体过大时的响应
    
    Args:
        error: 错误对象
    
    Returns:
        JSON: 错误信息JSON
    """
    logger.warning(f'413错误 - 请求过大: {request.url}')
    return jsonify({
        'error': '请求体过大',
        'message': '请求数据超过最大限制（16MB）',
        'status': 413
    }), 413

# ==================== 安全中间件 ====================

@app.after_request
def add_security_headers(response):
    """
    在每个响应中添加安全头
    """
    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    return response

# ==================== 应用启动 ====================

if __name__ == '__main__':
    """
    主程序入口
    启动Flask开发服务器
    """
    # 打印启动信息
    print("=" * 50)
    print("🛡️  WAF 应用启动")
    print("=" * 50)
    print(f"📂 项目目录: {os.path.dirname(os.path.abspath(__file__))}")
    print(f"🐍 Python版本: {sys.version}")
    print(f"🔧 调试模式: {'开启' if DEBUG else '关闭'}")
    print(f"📝 日志级别: {LOG_LEVEL}")
    print("=" * 50)
    print(f"✅ WAF应用启动成功: http://{HOST}:{PORT}")
    print(f"🏥 健康检查: http://{HOST}:{PORT}/health")
    print(f"🧪 测试路由: POST http://{HOST}:{PORT}/test")
    print("=" * 50)
    
    # 记录启动日志
    logger.info(f'WAF应用启动 - 监听 {HOST}:{PORT}')
    
    # 启动Flask应用
    app.run(
        host=HOST,
        port=PORT,
        debug=DEBUG
    )
