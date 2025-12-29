# CentOS部署指南

本指南详细说明如何在CentOS系统上部署和运行WAF项目。

## 环境要求

- CentOS 7/8/Rocky Linux 8+
- Python 3.8+
- 2GB+ RAM
- 500MB+ 磁盘空间

## 第一步：系统准备

### 1. 更新系统

```bash
# 更新系统包
sudo yum update -y

# 安装EPEL仓库（可选，但推荐）
sudo yum install epel-release -y
```

### 2. 安装开发工具

```bash
# 安装开发工具包
sudo yum groupinstall "Development Tools" -y

# 安装Python相关依赖
sudo yum install -y python3 python3-pip python3-devel

# 安装编译和加密相关依赖
sudo yum install -y openssl-devel libffi-devel bzip2-devel
```

### 3. 验证Python安装

```bash
# 检查Python版本
python3 --version

# 检查pip版本
pip3 --version

# 确保pip已升级
pip3 install --upgrade pip setuptools wheel
```

### 4. 安装git（如果需要从仓库克隆）

```bash
sudo yum install -y git
```

## 第二步：项目设置

### 1. 获取项目代码

```bash
# 克隆项目（如果使用git）
git clone <repository-url> /home/waf-project
cd /home/waf-project

# 或手动上传并解压
```

### 2. 创建虚拟环境

```bash
# 进入项目目录
cd /home/waf-project

# 创建Python虚拟环境
python3 -m venv venv

# 激活虚拟环境
source venv/bin/activate

# 验证激活（提示符应显示(venv)）
which python
which pip
```

### 3. 安装依赖

```bash
# 升级pip
pip install --upgrade pip setuptools wheel

# 安装项目依赖
pip install -r requirements.txt
```

### 4. 验证安装

```bash
# 检查Flask是否安装
python -c "import flask; print(flask.__version__)"

# 检查其他依赖
python -c "import werkzeug; print(werkzeug.__version__)"
```

## 第三步：配置

### 1. 编辑配置文件

```bash
# 使用文本编辑器打开config.py
vi config.py

# 或使用其他编辑器
nano config.py
```

### 2. 主要配置项

```python
# Flask应用配置
FLASK_HOST = '0.0.0.0'    # 监听所有网卡
FLASK_PORT = 5000         # 监听端口
FLASK_DEBUG = False       # 生产环境设为False

# 日志配置
LOG_DIR = '/home/waf-project/logs'
LOG_LEVEL = 'INFO'

# WAF配置
MAX_REQUEST_SIZE = 1048576  # 1MB
BLOCK_MESSAGE = 'Forbidden - Request blocked by WAF'
```

### 3. 创建日志目录

```bash
# 创建日志目录
mkdir -p /home/waf-project/logs

# 设置权限
chmod 755 /home/waf-project/logs
```

## 第四步：测试运行

### 1. 开发模式测试

```bash
# 激活虚拟环境
source venv/bin/activate

# 启动应用
python app.py
```

如果一切正常，应看到类似输出：

```
╔══════════════════════════════════════════════════════════════╗
║                    WAF - Web Application Firewall             ║
║  Host: 0.0.0.0                                           ║
║  Port: 5000                                              ║
║  Debug: False                                             ║
╚══════════════════════════════════════════════════════════════╝
```

### 2. 测试端点

在浏览器或使用curl访问：

```bash
# 健康检查
curl http://localhost:5000/health

# 获取信息
curl http://localhost:5000/info

# 测试端点
curl http://localhost:5000/test

# JSON测试
curl -X POST http://localhost:5000/test/json \
  -H "Content-Type: application/json" \
  -d '{"key": "value"}'
```

## 第五步：生产部署

### 1. 使用Gunicorn

```bash
# 激活虚拟环境
source venv/bin/activate

# 安装Gunicorn（如果在requirements.txt中已包含则跳过）
pip install gunicorn

# 启动（2个工作进程，绑定0.0.0.0:5000）
gunicorn -w 2 -b 0.0.0.0:5000 app:app

# 或使用更多配置
gunicorn \
  --workers 4 \
  --bind 0.0.0.0:5000 \
  --timeout 120 \
  --access-logfile /home/waf-project/logs/gunicorn.log \
  --error-logfile /home/waf-project/logs/gunicorn_error.log \
  app:app
```

### 2. 创建systemd服务

```bash
# 创建服务文件
sudo vi /etc/systemd/system/waf.service
```

服务文件内容：

```ini
[Unit]
Description=WAF - Web Application Firewall
After=network.target

[Service]
User=www-data
Group=www-data
WorkingDirectory=/home/waf-project
Environment="PATH=/home/waf-project/venv/bin"
ExecStart=/home/waf-project/venv/bin/gunicorn \
  --workers 4 \
  --bind 0.0.0.0:5000 \
  --timeout 120 \
  --access-logfile /home/waf-project/logs/gunicorn.log \
  --error-logfile /home/waf-project/logs/gunicorn_error.log \
  app:app
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### 3. 启动服务

```bash
# 重新加载systemd
sudo systemctl daemon-reload

# 启用服务
sudo systemctl enable waf

# 启动服务
sudo systemctl start waf

# 检查状态
sudo systemctl status waf
```

## 第六步：防火墙配置

### 1. 使用firewalld（CentOS 7+）

```bash
# 开放端口
sudo firewall-cmd --permanent --add-port=5000/tcp

# 重新加载
sudo firewall-cmd --reload

# 验证
sudo firewall-cmd --list-ports
```

### 2. 使用iptables（CentOS 6）

```bash
# 开放端口
sudo iptables -I INPUT -p tcp --dport 5000 -j ACCEPT

# 保存规则
sudo service iptables save
```

## 第七步：SELinux配置

如果启用了SELinux，可能需要额外配置：

```bash
# 检查SELinux状态
getenforce

# 临时禁用（不推荐用于生产）
# setenforce 0

# 永久禁用（需要重启）
# 编辑 /etc/selinux/config
# SELINUX=disabled

# 或配置允许httpd访问网络
sudo setsebool -P httpd_can_network_connect 1

# 允许httpd读取应用文件
sudo setsebool -P httpd_read_user_content 1

# 允许日志写入
sudo setsebool -P httpd_sys_script_anon_write 1
```

## 日志管理

### 1. 日志文件位置

```
/home/waf-project/logs/
├── waf.log           # 主日志
├── requests.log      # 请求日志
├── security.log      # 安全事件日志
├── gunicorn.log      # Gunicorn访问日志
└── gunicorn_error.log # Gunicorn错误日志
```

### 2. 配置日志轮转

```bash
# 创建日志轮转配置
sudo vi /etc/logrotate.d/waf
```

配置内容：

```
/home/waf-project/logs/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    create 0640 www-data www-data
    sharedscripts
    postrotate
        systemctl reload gunicorn > /dev/null 2>&1 || true
    endscript
}
```

## 常见问题解决

### 问题1：端口被占用

```bash
# 查找占用端口的进程
sudo lsof -i :5000
# 或
sudo netstat -tulpn | grep 5000

# 终止进程
sudo kill <PID>

# 或更改端口
# 在config.py中修改FLASK_PORT
```

### 问题2：权限被拒绝

```bash
# 检查目录权限
ls -la /home/waf-project/

# 修复权限
sudo chown -R www-data:www-data /home/waf-project/
sudo chmod -R 755 /home/waf-project/
```

### 问题3：虚拟环境无法激活

```bash
# 重新创建虚拟环境
rm -rf venv
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 问题4：模块导入错误

```bash
# 确保在项目根目录运行
cd /home/waf-project

# 检查Python路径
python -c "import sys; print(sys.path)"

# 手动添加路径
export PYTHONPATH=/home/waf/project:$PYTHONPATH
```

### 问题5：Gunicorn启动失败

```bash
# 检查错误日志
tail -f /home/waf-project/logs/gunicorn_error.log

# 检查端口是否可用
netstat -tulpn | grep 5000

# 确保所有依赖已安装
source venv/bin/activate
pip install -r requirements.txt
```

### 问题6：SELinux阻止访问

```bash
# 检查审计日志
sudo ausearch -m avc -c httpd

# 临时禁用SELinux测试
sudo setenforce 0

# 如果是SELinux问题，使用以下命令解决
sudo ausearch -m avc -c httpd | sudo audit2allow -M mywaf
sudo semodule -i mywaf.pp
```

## 性能优化

### 1. 增加工作进程

根据CPU核心数调整Gunicorn工作进程数：

```bash
# 查看CPU核心数
nproc

# 启动时指定（建议：CPU核心数 * 2 + 1）
gunicorn -w 7 -b 0.0.0.0:5000 app:app
```

### 2. 增加超时时间

对于长时间运行的请求：

```bash
gunicorn -w 4 -b 0.0.0.0:5000 --timeout 300 app:app
```

### 3. 启用keep-alive

```bash
gunicorn -w 4 -b 0.0.0.0:5000 --keep-alive 5 app:app
```

## 监控

### 1. 检查服务状态

```bash
# systemd服务状态
sudo systemctl status waf

# 进程状态
ps aux | grep gunicorn
```

### 2. 查看日志

```bash
# 实时查看日志
tail -f /home/waf-project/logs/waf.log

# 查看错误日志
tail -f /home/waf-project/logs/gunicorn_error.log
```

### 3. 监控资源使用

```bash
# CPU和内存使用
top -p $(pgrep gunicorn)

# 网络连接
ss -tulpn | grep 5000
```

## 备份和恢复

### 1. 备份配置

```bash
# 备份配置文件
cp /home/waf-project/config.py /backup/config.py.$(date +%Y%m%d)
```

### 2. 备份规则

```bash
# 导出规则
curl http://localhost:5000/rules > /backup/rules.json
```

### 3. 恢复

```bash
# 恢复配置
cp /backup/config.py.20231201 /home/waf-project/config.py

# 重启服务
sudo systemctl restart waf
```

## 安全建议

1. **修改默认密钥**
   ```python
   FLASK_SECRET_KEY = 'your-very-long-random-string-here'
   ```

2. **启用HTTPS**
   - 使用反向代理（如Nginx）配置SSL
   - 或使用Gunicorn的SSL支持

3. **限制IP访问**
   - 使用防火墙规则
   - 配置IP白名单

4. **定期更新**
   ```bash
   # 检查依赖更新
   pip list --outdated
   
   # 更新依赖
   pip install -r requirements.txt --upgrade
   ```

5. **监控安全日志**
   - 定期检查 `/home/waf-project/logs/security.log`
   - 设置日志告警
