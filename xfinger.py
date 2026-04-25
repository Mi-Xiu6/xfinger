import re       #正则
import sys      # 系统模块
import time     # 时间模块
import csv      # 读取csv文件
import os       # 文件和路径
import signal   # 信号处理，捕获Ctrl+C
import argparse # 解析命令行参数
import logging  # 日志（忽略日志输出）
import ssl      # ssl，用于获取证书
import socket   # 套接字
import html     # html转义
import chardet  # 字符编码检测
from urllib.parse import urlparse   # url解析
from concurrent.futures import ThreadPoolExecutor, as_completed     # 线程池
import warnings # 警告控制
with warnings.catch_warnings():
    warnings.simplefilter("ignore")

    import requests # 请求库
import mmh3     # 用于计算favicon哈希
import yaml     # 解析yaml文件
import urllib3  # 底层http库，用于禁用警告
from cryptography import x509   # 处理x.509证书
from cryptography.hazmat.backends import default_backend
from requests.packages.urllib3.exceptions import InsecureRequestWarning
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

if not sys.warnoptions:
    os.environ["PYTHONWARNINGS"] = "ignore"
# 禁用所有警告
warnings.filterwarnings("ignore")  # 关闭所有警告输出
warnings.simplefilter("ignore")
# 禁用SSL警告
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
# 单独忽略 requests 依赖版本警告
try:
    warnings.filterwarnings("ignore", category=InsecureRequestWarning)
except:
    pass
# 日志输出
logging.basicConfig(level=logging.ERROR, format='%(message)s')
logger = logging.getLogger(__name__)
# 用于Ctrl+C中断时停止扫描
stop_flag = False

BANNER = '''\033[34m
--[[
                 ___                              
               /'___)_                            
       ______ | (__ (_)  ___     __     __   _ __ 
(`\/')(______)| ,__)| |/' _ `\ /'_ `\ /'__`\( '__)
 >  <         | |   | || ( ) |( (_) |(  ___/| |   
(_/\_)        (_)   (_)(_) (_)`\__  |`\____)(_)   
                              ( )_) |             
                               \___/'             
--]]   --version 1.0.0\033[0m
'''
# 处理Ctrl+C中断
def signal_handler(sig, frame):
    global stop_flag
    if not stop_flag:
        print("\n[*] Stopping...", file=sys.stderr)
        stop_flag = True
# ----------------------------------------------------------------------------------------------------------------------
signal.signal(signal.SIGINT, signal_handler)
# 威胁等级关键词
HIGH_RISK_KEYWORDS = [
# 漏洞类型
    '0day', '1day', 'nday', '漏洞', '未授权', 'RCE', '命令执行', '代码执行',
    '注入', 'SQL', '上传', 'getshell', '弱口令', '越权', '反序列化',
    '文件读取', '信息泄露', '任意文件', '远程代码', '权限绕过', '权限提升',
    '逻辑漏洞', '越权访问', '未授权访问', '认证绕过', '暴力破解', '撞库',
    '缓冲区溢出', '堆溢出', '栈溢出', '整数溢出', '格式化字符串', 'UAF',
    'SSRF', 'XXE', 'XSS', 'CSRF', 'CRLF', '路径遍历', '目录遍历',
    '敏感信息泄露', '源码泄露', '配置泄露', '备份泄露', 'SVN泄露', 'Git泄露',
    '中间件漏洞', '框架漏洞', 'CMS漏洞', '模板注入', 'SSTI', 'EL表达式注入',
    '表达式注入', 'SpEL注入', 'OGNL注入', 'JNDI注入', 'LDAP注入',
    'NoSQL注入', 'HQL注入', 'SQL注入', 'SQL盲注', '报错注入', '堆叠注入',
    # 高危组件/系统
    'Shiro', 'Fastjson', 'Log4j', 'Log4shell', 'Spring', 'Struts2', 'WebLogic',
    'WebSphere', 'JBoss', 'Tomcat', 'Jenkins', 'Nexus', 'Harbor', 'GitLab',
    'Confluence', 'Jira', 'Zookeeper', 'Elasticsearch', 'Kibana', 'Logstash',
    'Redis未授权', 'MongoDB未授权', 'Memcached未授权', 'Docker未授权',
    'Kubernetes', 'k8s', 'etcd', 'Consul', 'Nacos', 'Apollo', 'XXL-JOB',
    'Druid', 'Alibaba', 'Tencent', 'Baidu', '华为', '中兴', 'H3C', '锐捷',
    '深信服', '奇安信', '绿盟', '天融信', '启明星辰', '安恒', '山石网科',
    '飞塔', 'FortiGate', 'PaloAlto', 'Cisco', 'Juniper', 'F5', 'Array',
    'Radware', 'A10', 'Citrix', 'VMware', 'vCenter', 'ESXi', 'Horizon',
    'Exchange', 'SharePoint', 'Outlook', 'OWA', 'ADFS', 'AD域', 'LDAP',
    'RDP', 'SSH', 'Telnet', 'FTP', 'SMB', 'NFS', 'RPC', 'DCOM', 'WMI',
    '永恒之蓝', 'MS17-010', 'CVE-', 'CNVD-', 'CNNVD-', 'POC', 'EXP',
    '黑客工具', 'Webshell', '后门', '木马', '挖矿', '勒索', '僵尸网络',
    'CobaltStrike', 'Metasploit', 'BeEF', 'Empire', 'Mimikatz',
    # 红队关注
    '攻防', '渗透', '扫描', '爆破', '嗅探', '中间人', 'ARP欺骗',
    'DNS劫持', '域名接管', '子域名接管', '云泄露', 'OSS', 'S3',
    '供应链攻击', '依赖混淆', '软件源替换',
    # 新增常见高危指纹
    'OA', 'ERP', 'CRM', 'EHR', 'HRM', 'BI', '报表', '财务', '金蝶', '用友',
    '泛微', '致远', '通达', '蓝凌', '万户', '金和', '红帆', '协达',
    '华天动力', '今目标', '云星空', 'NC', 'U8', 'T+', 'EAS', 'K/3',
    'DedeCMS', 'EmpireCMS', 'PHPcms', 'MetInfo', 'Discuz', 'WordPress',
    'Joomla', 'Drupal', 'Typecho', 'Z-Blog', 'PHPCMS', '齐博', '帝国',
    '织梦', '易优', '杰奇', '米拓', '凡科', '云路', '迅睿', '站群',
    '若依', 'Jeecg', 'JeecgBoot', 'SpringBoot', 'Vue', 'React', 'Angular',
    'ThinkPHP', 'Laravel', 'Yii', 'CodeIgniter', 'CakePHP', 'Symfony',
    'Zend', 'Slim', 'Phalcon', 'Swoole', 'Workerman', 'GatewayWorker',
    'Swoft', 'Hyperf', 'EasySwoole', 'Mix', 'ThinkCMF', 'OneThink',
    'WeCenter', 'Tipask', 'HDWiki', 'Wecenter', 'Weiphp', 'We7'
]
MEDIUM_RISK_KEYWORDS = [
# 中危漏洞类型
    '默认', '弱密码', '信息泄露', '目录遍历', 'XSS', 'CSRF', 'SSRF', 'XXE',
    '跨站脚本', '跨站请求伪造', '服务端请求伪造', 'XML外部实体注入',
    'HTTP头注入', '响应拆分', 'URL重定向', '开放重定向', '点击劫持',
    '内容欺骗', 'MIME类型混淆', '文件包含', '本地文件包含', '远程文件包含',
    '路径规范化', '符号链接攻击', '临时文件泄露', '备份文件泄露',
    '测试页面泄露', 'phpinfo', '探针', 'phpMyAdmin', 'adminer',
    '后台', '管理面板', '登录页', '控制台', '仪表盘', '监控',
    '日志', '调试', '错误详情', '堆栈跟踪', '异常信息',
    # 中危组件/系统
    'Nginx', 'Apache', 'IIS', 'Lighttpd', 'Caddy', 'Traefik', 'Envoy',
    'HAProxy', 'Keepalived', 'LVS', 'F5', 'Array', 'Radware', 'A10',
    'Citrix', 'VMware', 'VirtualBox', 'KVM', 'Xen', 'OpenStack',
    'CloudStack', 'OpenNebula', 'Proxmox', 'Docker', 'Podman', 'Containerd',
    'Kubernetes', 'k3s', 'k0s', 'Rancher', 'Portainer', 'KubeSphere',
    'KubeEdge', 'KubeVirt', 'Istio', 'Linkerd', 'Consul', 'Nacos',
    'Eureka', 'Zookeeper', 'Etcd', 'Redis', 'Memcached', 'MongoDB',
    'MySQL', 'PostgreSQL', 'Oracle', 'SQL Server', 'DB2', 'Sybase',
    'Informix', 'MariaDB', 'TiDB', 'OceanBase', 'GaussDB', 'Kingbase',
    '达梦', '人大金仓', '南大通用', '神州通用', '瀚高', '优炫',
    'Elasticsearch', 'Logstash', 'Kibana', 'Beats', 'Graylog', 'Splunk',
    'Fluentd', 'FluentBit', 'Vector', 'Loki', 'Prometheus', 'Grafana',
    'Alertmanager', 'Thanos', 'Cortex', 'Mimir', 'VictoriaMetrics',
    'Zabbix', 'Nagios', 'Icinga', 'Cacti', 'OpenNMS', 'LibreNMS',
    'Netdata', 'Glances', 'htop', 'iotop', 'nmon', 'sar', 'sysstat',
    'Rsyslog', 'Syslog-ng', 'Logrotate', 'Cron', 'Ansible', 'Salt',
    'Puppet', 'Chef', 'Terraform', 'Packer', 'Vagrant', 'Docker Compose',
    'Docker Swarm', 'K3s', 'RKE', 'Kubeadm', 'Minikube', 'Kind',
    'Helm', 'Kustomize', 'Skaffold', 'Tilt', 'DevSpace', 'Okteto',
    'Jenkins', 'GitLab CI', 'GitHub Actions', 'CircleCI', 'Travis CI',
    'TeamCity', 'Bamboo', 'GoCD', 'Drone', 'Woodpecker', 'ArgoCD',
    'Flux', 'Spinnaker', 'Tekton', 'Kubeflow', 'MLflow', 'Kedro',
    'Airflow', 'Luigi', 'Dagster', 'Prefect', 'Metaflow', 'Nextflow',
    'Snakemake', 'CWL', 'WDL', 'Galaxy', 'Jupyter', 'Zeppelin',
    'Notebook', 'RStudio', 'Shiny', 'Dash', 'Streamlit', 'Panel',
    'Gradio', 'Voila', 'Solara', 'NiceGUI', 'FastAPI', 'Django',
    'Flask', 'Bottle', 'Pyramid', 'Tornado', 'Sanic', 'Vibora',
    'Quart', 'Starlette', 'Responder', 'Masonite', 'CubicWeb',
    'Zope', 'Plone', 'Drupal', 'Joomla', 'WordPress', 'Ghost',
    'Hexo', 'Hugo', 'Jekyll', 'Pelican', 'Nikola', 'Sphinx',
    'MkDocs', 'GitBook', 'ReadTheDocs', 'Confluence', 'MediaWiki',
    'DokuWiki', 'TikiWiki', 'PmWiki', 'MoinMoin', 'Oddmuse',
    'Foswiki', 'TWiki', 'XWiki', 'Semantic MediaWiki', 'BlueSpice',
    'Kano', 'Trac', 'Redmine', 'GitLab', 'Gitea', 'Gogs', 'Bitbucket',
    'SourceForge', 'GitHub', 'GitLab Pages', 'GitHub Pages', 'Netlify',
    'Vercel', 'Cloudflare Pages', 'Surge', 'Render', 'Heroku',
    'DigitalOcean', 'Linode', 'Vultr', 'AWS', 'EC2', 'S3', 'RDS',
    'Lambda', 'API Gateway', 'CloudFront', 'Route53', 'ELB', 'ALB',
    'NLB', 'VPC', 'IAM', 'CloudWatch', 'CloudTrail', 'Config',
    'GuardDuty', 'Inspector', 'Macie', 'Shield', 'WAF', 'Firewall Manager',
    'Azure', 'Azure AD', 'Azure Storage', 'Azure Functions', 'App Service',
    'AKS', 'ACR', 'Azure Front Door', 'Azure CDN', 'Azure DNS',
    'Azure Load Balancer', 'Azure Firewall', 'Azure WAF', 'Azure Sentinel',
    'Google Cloud', 'GCE', 'GKE', 'Cloud Run', 'Cloud Functions',
    'Cloud Storage', 'BigQuery', 'Cloud SQL', 'Spanner', 'Firestore',
    'Datastore', 'Pub/Sub', 'Cloud Tasks', 'Cloud Scheduler', 'Cloud Build',
    'Cloud Deploy', 'Cloud Endpoints', 'API Gateway', 'Cloud CDN',
    'Cloud Armor', 'Cloud NAT', 'Cloud VPN', 'Interconnect', 'Direct Peering',
    'Cloud Router', 'Cloud DNS', 'Cloud Load Balancing', 'Cloud Monitoring',
    'Cloud Logging', 'Cloud Trace', 'Cloud Profiler', 'Cloud Debugger',
    'Cloud Error Reporting', 'Cloud Alerting', 'Cloud Incident Response',
    'Security Command Center', 'Web Security Scanner', 'Cloud IDS',
    'Cloud DLP', 'Cloud KMS', 'Cloud HSM', 'Cloud EKM', 'Cloud IAM',
    'Cloud Identity', 'Cloud Directory Sync', 'Cloud Managed Microsoft AD',
    'Cloud SCC', 'Cloud Asset Inventory', 'Cloud OS Login', 'Cloud IAP',
    'Cloud NAT', 'Cloud VPN', 'Cloud Interconnect', 'Cloud Peering',
    'Cloud CDN', 'Cloud Armor', 'Cloud WAF', 'Cloud Load Balancing',
    'Cloud DNS', 'Cloud Monitoring', 'Cloud Logging', 'Cloud Trace',
    'Cloud Profiler', 'Cloud Debugger', 'Cloud Error Reporting',
    'Cloud Alerting', 'Cloud Incident Response', 'Security Command Center',
    'Web Security Scanner', 'Cloud IDS', 'Cloud DLP', 'Cloud KMS',
    'Cloud HSM', 'Cloud EKM', 'Cloud IAM', 'Cloud Identity',
    'Cloud Directory Sync', 'Cloud Managed Microsoft AD', 'Cloud SCC',
    'Cloud Asset Inventory', 'Cloud OS Login', 'Cloud IAP',
    # 通用技术
    'API', 'REST', 'SOAP', 'GraphQL', 'gRPC', 'WebSocket', 'MQTT',
    'AMQP', 'STOMP', 'JMS', 'Kafka', 'RabbitMQ', 'ActiveMQ', 'Artemis',
    'Pulsar', 'NSQ', 'NATS', 'Redis Streams', 'RocketMQ', 'Pulsar',
    'Celery', 'RQ', 'Dramatiq', 'Huey', 'TaskTiger', 'python-rq',
    'Apache', 'Tomcat', 'Jetty', 'Undertow', 'Netty', 'Vert.x',
    'Reactor', 'Akka', 'Quasar', 'Kilim', 'Coroutine', 'async/await',
    'asyncio', 'trio', 'curio', 'anyio', 'gevent', 'eventlet',
    'greenlet', 'stackless', 'CSP', 'Go', 'Rust', 'Zig', 'Odin',
    'V', 'Nim', 'Crystal', 'Elixir', 'Erlang', 'Haskell', 'OCaml',
    'F#', 'Scala', 'Clojure', 'Groovy', 'Kotlin', 'Java', 'C#', 'VB.NET',
    'F#', 'PowerShell', 'Bash', 'Zsh', 'Fish', 'Python', 'Ruby',
    'Perl', 'PHP', 'Lua', 'R', 'Julia', 'Matlab', 'Octave', 'Scilab',
    'SageMath', 'Maple', 'Mathematica', 'Wolfram', 'SymPy', 'NumPy',
    'SciPy', 'Pandas', 'Matplotlib', 'Seaborn', 'Plotly', 'Bokeh',
    'Altair', 'Vega', 'D3', 'ECharts', 'Highcharts', 'Chart.js',
    'ApexCharts', 'Google Charts', 'Tableau', 'Power BI', 'Qlik',
    'Looker', 'Metabase', 'Redash', 'Superset', 'DataStudio',
    'DataWrapper', 'Flourish', 'Observable', 'Jupyter', 'Zeppelin',
    'RStudio', 'Shiny', 'Dash', 'Streamlit', 'Panel', 'Gradio',
    'Voila', 'Solara', 'NiceGUI', 'FastAPI', 'Django', 'Flask',
    'Bottle', 'Pyramid', 'Tornado', 'Sanic', 'Vibora', 'Quart',
    'Starlette', 'Responder', 'Masonite', 'CubicWeb', 'Zope',
    'Plone', 'Drupal', 'Joomla', 'WordPress', 'Ghost', 'Hexo',
    'Hugo', 'Jekyll', 'Pelican', 'Nikola', 'Sphinx', 'MkDocs',
    'GitBook', 'ReadTheDocs', 'Confluence', 'MediaWiki', 'DokuWiki',
    'TikiWiki', 'PmWiki', 'MoinMoin', 'Oddmuse', 'Foswiki', 'TWiki',
    'XWiki', 'Semantic MediaWiki', 'BlueSpice', 'Kano', 'Trac',
    'Redmine', 'GitLab', 'Gitea', 'Gogs', 'Bitbucket', 'SourceForge',
    'GitHub', 'GitLab Pages', 'GitHub Pages', 'Netlify', 'Vercel',
    'Cloudflare Pages', 'Surge', 'Render', 'Heroku', 'DigitalOcean',
    'Linode', 'Vultr', 'AWS', 'Azure', 'Google Cloud', 'Alibaba Cloud',
    'Tencent Cloud', 'Huawei Cloud', 'Baidu Cloud', 'JD Cloud',
    'QingCloud', 'UCloud', 'Kingsoft Cloud', 'Oracle Cloud',
    'IBM Cloud', 'Salesforce', 'SAP', 'Oracle', 'Microsoft',
    'Apple', 'Google', 'Amazon', 'Facebook', 'Twitter', 'LinkedIn',
    'Netflix', 'Spotify', 'Uber', 'Airbnb', 'Pinterest', 'Snapchat',
    'TikTok', 'Instagram', 'WhatsApp', 'Telegram', 'Signal', 'WeChat',
    'QQ', 'Alipay', 'WeChat Pay', 'Apple Pay', 'Google Pay',
    'Samsung Pay', 'PayPal', 'Stripe', 'Square', 'Adyen', 'Braintree',
    'Authorize.Net', 'Worldpay', 'Global Payments', 'Fiserv',
    'Fidelity', 'Visa', 'Mastercard', 'American Express', 'Discover',
    'JCB', 'UnionPay', 'Diners Club', 'Maestro', 'Visa Electron',
    'Mastercard Debit', 'American Express Debit', 'Discover Debit',
    'JCB Debit', 'UnionPay Debit', 'Diners Club Debit', 'Maestro Debit',
    '支付宝', '微信支付', '银联', '云闪付', '京东支付', '百度钱包',
    '小米支付', '华为支付', 'OPPO支付', 'vivo支付', '魅族支付',
    '三星支付', '苹果支付', '谷歌支付', '微软支付', '亚马逊支付',
    '脸书支付', '推特支付', '领英支付', '网飞支付', '声田支付',
    '优步支付', '爱彼迎支付', '拼趣支付', '色拉布支付', '抖音支付',
    '照片墙支付', '瓦次普支付', '电报支付', '信号支付', '微信支付',
    'QQ支付', '支付宝支付', '银联支付', '云闪付支付', '京东支付',
    '百度钱包支付', '小米支付', '华为支付', 'OPPO支付', 'vivo支付',
    '魅族支付', '三星支付', '苹果支付', '谷歌支付', '微软支付',
    '亚马逊支付', '脸书支付', '推特支付', '领英支付', '网飞支付',
    '声田支付', '优步支付', '爱彼迎支付', '拼趣支付', '色拉布支付',
    '抖音支付', '照片墙支付', '瓦次普支付', '电报支付', '信号支付'
]
# 根据指纹判断威胁
def get_threat_level(finger_name):
    name_lower = finger_name.lower()
    for kw in HIGH_RISK_KEYWORDS:
        if kw.lower() in name_lower:
            return 'HIGH'
    for kw in MEDIUM_RISK_KEYWORDS:
        if kw.lower() in name_lower:
            return 'MEDIUM'
    return 'LOW'
# ----------------------------------------------------------------------------------------------------------------------
def colorize(text, level):
    if level == 'HIGH':
        return f'\033[31m{text}\033[0m'
    elif level == 'MEDIUM':
        return f'\033[33m{text}\033[0m'
    elif level == 'LOW':
        return f'\033[32m{text}\033[0m'
    return text
# ----------------------------------------------------------------------------------------------------------------------
# 指纹匹配规则
class FingerRule:
    __slots__ = ('name', 'threat_level', 'sub_rules')
    #-------------------------------------------------------------------------------------------------------------------
    def __init__(self, name, rule_str):
        self.name = name
        self.threat_level = get_threat_level(name)
        self.sub_rules = []
        self._parse_rule(rule_str)
    # ------------------------------------------------------------------------------------------------------------------
    # 解析规则字符串
    def _parse_rule(self, rule_str):
        parts = [p.strip() for p in rule_str.split('&&')]
        for part in parts:
            if '=' not in part:
                self.sub_rules.append(('body', part, False, None))
                continue
            typ, value = part.split('=', 1)
            typ = typ.strip().lower()
            value = value.strip().strip('"\'')
            if typ == 'icon_hash':
                self.sub_rules.append((typ, value, False, None))
                continue
            is_regex = value.startswith('/') and value.endswith('/')
            compiled = None
            if is_regex:
                pattern = value[1:-1]
                if pattern:
                    try:
                        compiled = re.compile(pattern, re.IGNORECASE)
                    except re.error:
                        is_regex = False
                else:
                    is_regex = False
            self.sub_rules.append((typ, value if not is_regex else pattern, is_regex, compiled))
    # ------------------------------------------------------------------------------------------------------------------
    def match(self, info):
        # 遍历所有子规则
        for typ, pattern, is_regex, compiled in self.sub_rules:
            if typ == 'body':
                text = info.get('body', '')
            elif typ == 'header':
                headers = info.get('headers', {})
                text = ' '.join(f"{k}: {v}" for k, v in headers.items())
            elif typ == 'title':
                text = info.get('title', '')
            elif typ == 'server':
                text = info.get('server', '')
            elif typ == 'icon_hash':
                target_hash = info.get('icon_hash')
                if target_hash is None:
                    return False
                return str(target_hash) == pattern
            elif typ == 'cert':
                text = info.get('cert', '')
            else:
                continue
            # ----------------------------------------------------------------------------------------------------------
            # 执行匹配
            if is_regex:
                if compiled is None:
                    if pattern.lower() not in text.lower():
                        return False
                else:
                    if not compiled.search(text):
                        return False
            else:
                if pattern.lower() not in text.lower():
                    return False
        return True
# ----------------------------------------------------------------------------------------------------------------------
# 指纹库
class FingerDB:
    def __init__(self):
        self.rules = []
    # ------------------------------------------------------------------------------------------------------------------
    def load_yaml_file(self, filepath):
        with open(filepath, 'r', encoding='utf-8') as f:
            data = yaml.safe_load(f)
        if isinstance(data, dict):
            for name, rule_list in data.items():
                if not isinstance(rule_list, list):
                    rule_list = [rule_list]
                for rule in rule_list:
                    if isinstance(rule, str):
                        self.rules.append(FingerRule(name, rule))
                    elif isinstance(rule, dict):
                        rule_str = ' && '.join(f'{k}={v}' for k, v in rule.items())
                        self.rules.append(FingerRule(name, rule_str))
        elif isinstance(data, list):
            for item in data:
                name = item.get('name')
                rule = item.get('rule')
                if name and rule:
                    self.rules.append(FingerRule(name, rule))
        else:
            raise ValueError(f'不支持的YAML格式: {filepath}')
    # ------------------------------------------------------------------------------------------------------------------
    def match(self, info, min_level='LOW'):
        matched = []
        level_order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
        for rule in self.rules:
            if rule.match(info) and level_order[rule.threat_level] <= level_order[min_level]:
                matched.append(rule)
        matched.sort(key=lambda r: level_order[r.threat_level])
        return matched
# ----------------------------------------------------------------------------------------------------------------------
# 获取favicon的hash
def get_favicon_hash(url, session, timeout=5):
    try:
        # 1. 获取首页，提取link[rel="icon"]
        response = session.get(url, timeout=(3, timeout), verify=False, allow_redirects=True)
        if response.status_code == 200:
            text = decode_content(response.content)
            # 匹配 favicon 链接
            pattern = r'<link[^>]+rel=["\'](?:shortcut\s+)?icon["\'][^>]+href=["\']([^"\']+)["\']'
            match = re.search(pattern, text, re.I)
            if not match:
                match = re.search(r'<link[^>]+href=["\']([^"\']+\.ico)["\'][^>]*>', text, re.I)
            if match:
                fav_url = match.group(1)
                # 补全URL
                if fav_url.startswith('//'):
                    fav_url = 'https:' + fav_url
                elif fav_url.startswith('/'):
                    scheme = urlparse(url).scheme
                    domain = urlparse(url).netloc
                    fav_url = f'{scheme}://{domain}{fav_url}'
                elif not fav_url.startswith('http'):
                    base = url.rstrip('/')
                    fav_url = base + '/' + fav_url.lstrip('/')
                ico_response = session.get(fav_url, timeout=(3, timeout), verify=False, allow_redirects=True)
                if ico_response.status_code == 200:
                    return mmh3.hash(ico_response.content)
        # 2. 保底：请求 /favicon.ico
        favicon_url = url.rstrip('/') + '/favicon.ico'
        ico_response = session.get(favicon_url, timeout=(3, timeout), verify=False, allow_redirects=True)
        if ico_response.status_code == 200:
            return mmh3.hash(ico_response.content)
    except Exception:
        pass
    return None
# ----------------------------------------------------------------------------------------------------------------------
# 证书获取
def get_cert_info(url, timeout=5):
    if not url.startswith('https'):
        return ''
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        port = parsed.port or 443
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as s_sock:
                der_cert = s_sock.getpeercert(True)
                cert = x509.load_der_x509_certificate(der_cert, default_backend())
                subject = cert.subject
                issuer = cert.issuer
                subject_str = ', '.join(f'{attr.oid._name}={attr.value}' for attr in subject)
                issuer_str = ', '.join(f'{attr.oid._name}={attr.value}' for attr in issuer)
                return f'Subject: {subject_str} | Issuer: {issuer_str}'
    except ImportError:
        print('\033[31m[!] 未安装 cryptography 库，无法提取证书信息。请运行: pip install cryptography\033[0m', file=sys.stderr)
        return ''
    except Exception:
        return ''
# ----------------------------------------------------------------------------------------------------------------------
# 解码HTML内容
def decode_content(content_bytes):
    # 先尝试 chardet 检测
    try:
        detected = chardet.detect(content_bytes)
        encoding = detected.get('encoding')
        if encoding:
            try:
                text = content_bytes.decode(encoding)
                if text.count('�') < len(text) * 0.01:
                    return text
            except:
                pass
    except:
        pass
    # 常见编码
    for enc in ('utf-8', 'gb18030', 'gbk', 'gb2312', 'latin-1', 'cp1252'):
        try:
            text = content_bytes.decode(enc)
            if text.count('�') < len(text) * 0.01:
                return text
        except UnicodeDecodeError:
            continue
    return content_bytes.decode('utf-8', errors='replace')
# ----------------------------------------------------------------------------------------------------------------------
# 标题
def extract_title(text):
    # 匹配 <title>
    name = re.findall(r'<title>(.*?)</title>', text, re.IGNORECASE | re.DOTALL)
    if name:
        title = re.sub(r'\s+', ' ', name[0].strip())
        title = html.unescape(title)
        if title:
            return title
    # ------------------------------------------------------------------------------------------------------------------
    # 匹配 <h1>
    h1_match = re.findall(r'<h1[^>]*>(.*?)</h1>', text, re.IGNORECASE | re.DOTALL)
    if h1_match:
        title = re.sub(r'<[^>]+>', '', h1_match[0])
        title = re.sub(r'\s+', ' ', title.strip())
        title = html.unescape(title)
        if title and len(title) < 100:
            return title
    # ------------------------------------------------------------------------------------------------------------------
    # 匹配错误页面
    error_match = re.search(r'(\d{3})\s+([A-Za-z\s]+)', text[:500])
    if error_match:
        status_code = error_match.group(1)
        status_text = error_match.group(2).strip()
        if 100 <= int(status_code) <= 599 and status_text:
            return f'{status_code} {status_text}'
    # ------------------------------------------------------------------------------------------------------------------
    # 匹配 <body> 文本
    body_match = re.search(r'<body[^>]*>(.*?)</body>', text, re.IGNORECASE | re.DOTALL)
    if body_match:
        body_text = re.sub(r'<[^>]+>', '', body_match.group(1))
        body_text = re.sub(r'\s+', ' ', body_text.strip())
        body_text = html.unescape(body_text)
        if body_text:
            return body_text[:100]
    # ------------------------------------------------------------------------------------------------------------------
    # 去除HTML标签
    plain_text = re.sub(r'<[^>]+>', '', text)
    plain_text = re.sub(r'\s+', ' ', plain_text.strip())
    plain_text = html.unescape(plain_text)
    if plain_text:
        return plain_text[:50]
    return ''
# ----------------------------------------------------------------------------------------------------------------------
# 获取url信息
def get_target_info(url, session, connect_timeout=5, read_timeout=10):
    try:
        for attempt in range(2):
            try:
                response = session.get(url, timeout=(connect_timeout, read_timeout), verify=False, allow_redirects=True)
                break
            except (requests.Timeout, requests.ConnectionError):
                if attempt == 1:
                    raise
                time.sleep(0.5)
        text = decode_content(response.content)
        title = extract_title(text)
        info = {
            'url': url,
            'status': response.status_code,
            'headers': {k.lower(): v for k, v in response.headers.items()},
            'body': text,
            'title': title,
            'server': response.headers.get('server', ''),
            'icon_hash': None,
            'cert': get_cert_info(url, connect_timeout)
        }
        return info
    except Exception:
        return None
# ----------------------------------------------------------------------------------------------------------------------
# 域名存活探测
def check_alive(url, session, connect_timeout=8, read_timeout=15, max_size=1024 * 1024):
    try:
        response = session.get(url, timeout=(connect_timeout, read_timeout), verify=False, allow_redirects=True, stream=True)
        content = b''
        for chunk in response.iter_content(chunk_size=8192):
            content += chunk
            if len(content) > max_size:
                break
        text = decode_content(content)
        title = extract_title(text)
        status = response.status_code
        dead_codes = {404, 410, 500, 502, 503, 504}
        if status in dead_codes:
            return status, title, False
        else:
            return status, title, True
    except requests.exceptions.Timeout:
        return None, '', False
    except requests.exceptions.SSLError:
        return None, '', False
    except requests.exceptions.ConnectionError as e:
        err_str = str(e).lower()
        if 'connection refused' in err_str or 'name or service not known' in err_str:
            return None, '', False
        else:
            return None, '', False
    except Exception:
        return None, '', False
# ----------------------------------------------------------------------------------------------------------------------
# 单目标指纹识别
def scan_single_finger(url, db, min_level, session, connect_timeout, read_timeout):
    info = get_target_info(url, session, connect_timeout, read_timeout)
    if info is None:
        return url, [], None, 0
    need_icon_hash = any(any(sub[0] == 'icon_hash' for sub in rule.sub_rules) for rule in db.rules)
    if need_icon_hash:
        info['icon_hash'] = get_favicon_hash(url, session)
    matched_rules = db.match(info, min_level)
    return url, matched_rules, info.get('title', ''), info.get('status', 0)
# ----------------------------------------------------------------------------------------------------------------------
# 路径清理
def clean_path(path):
    inv = re.compile(r'[\u200b\u200c\u200d\u2060\uFEFF\u202a-\u202e]')
    cleaned = inv.sub('', path)
    return cleaned if cleaned else path
# ----------------------------------------------------------------------------------------------------------------------
# 解析文件路径
def resolve_file_path(file_path):
    if not file_path:
        return None
    # 修复Windows路径中的转义字符：将 \n, \r, \t 等转义序列还原为实际字符
    file_path = file_path.replace('\\n', '\n').replace('\\r', '\r').replace('\\t', '\t')
    cleaned = clean_path(file_path)
    cleaned = os.path.normpath(cleaned)
    if os.path.exists(cleaned):
        return cleaned
    basename = os.path.basename(cleaned)
    if os.path.exists(basename):
        return basename
    return cleaned
# ----------------------------------------------------------------------------------------------------------------------
# 加载URL文件
def load_urls_file(file_path):
    file_path = resolve_file_path(file_path)
    if not os.path.exists(file_path):
        raise FileNotFoundError(f'\033[31m文件不存在: {file_path}\033[0m\n请将文件复制到脚本所在目录下')
    urls = []
    file_lower = file_path.lower()
    if file_lower.endswith('.csv'):
        with open(file_path, 'r', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            field_names_lower = [h.lower() for h in reader.fieldnames]
            target_col = None
            for col in ['host', 'domain']:
                if col in field_names_lower:
                    target_col = reader.fieldnames[field_names_lower.index(col)]
                    break
            if not target_col:
                raise ValueError(f'CSV文件缺少"host"或"domain"列，可用列: {reader.fieldnames}')
            for row in reader:
                value = row.get(target_col, '').strip()
                if value:
                    if not value.startswith(('http://', 'https://')):
                        value = 'http://' + value
                    urls.append(value)
    else:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line:
                    if not line.startswith(('http://', 'https://')):
                        line = 'http://' + line
                    urls.append(line)
    unique_urls = list(dict.fromkeys(urls))
    print(f'[DEBUG] 成功加载 {len(unique_urls)} 个 URL', file=sys.stderr)
    return unique_urls
# ----------------------------------------------------------------------------------------------------------------------
# 输出目录
def ensure_output_dirs():
    base_dir = 'Output'
    url_dir = os.path.join(base_dir, 'Urls')
    finger_dir = os.path.join(base_dir, 'Finger')
    os.makedirs(url_dir, exist_ok=True)
    os.makedirs(finger_dir, exist_ok=True)
    return url_dir, finger_dir
# ----------------------------------------------------------------------------------------------------------------------
# 等待退出
def wait_exit():
    try:
        input('\n[*] 按 Enter 键退出...')
    except KeyboardInterrupt:
        pass
# ----------------------------------------------------------------------------------------------------------------------
# 帮助信息
def print_custom_help():
    help_text = """\033[32m[*] 一款可以探测域名存活和指纹识别的工具
[*] BY.米修
[*] 联系方式: Dr-xiu6
[*] https://github.com/Mi-Xiu6/xfinger\033[0m
\033[33m--------------------------------------------------------------------------------------
Options:
 -h, --help                                     show help message and exit
 -f FINGERFILE, --fingerfile FINGFILE           指纹YAML文件路径，多个用逗号分隔
 -a ALIVE, --alive ALIVE                        域名存活探测,支持txt/csv文件,每行一个URL或包含host/domain列
 -l LIST, --list LIST                           URL列表文件(直接进行指纹识别)
 -t THREADS, --threads THREADS                  并发线程数(默认:10)
 -o OUTPUT, --output OUTPUT                     指纹识别结果输出文件名(可选,将放入 Output/Finger/ 目录)
 -ol OUTPUT_LIVE, --output-live OUTPUT_LIVE     域名存活探测结果输出文件名(可选,将放入 Output/Urls/ 目录)
 -ct CONN_TIMEOUT, --conn-timeout CONN_TIMEOUT  连接超时(秒)[默认8]
 -rt READ_TIMEOUT, --read-timeout READ_TIMEOUT  读取超时(秒)[默认15]
 -q, --quiet                                    静默模式
 --min-level {HIGH,MEDIUM,LOW}                  显示最低威胁等级(默认:LOW)
 --debug                                        调试模式
 --no-wait                                      扫描完成后直接退出
 --------------------------------------------------------------------------------------------\033[0m
"""
    print(help_text)
# ----------------------------------------------------------------------------------------------------------------------
# 控制台
def main():
    global stop_flag
    print(BANNER, end='')
    # -h/-help
    if '-h' in sys.argv or '--help' in sys.argv:
        print_custom_help()
        sys.exit(0)
    # ------------------------------------------------------------------------------------------------------------------
    # 解析参数
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('-f', '--fingerfile')
    parser.add_argument('-a', '--alive')
    parser.add_argument('-l', '--list')
    parser.add_argument('-t', '--threads', type=int, default=10)
    parser.add_argument('-o', '--output')
    parser.add_argument('-ol', '--output-live')
    parser.add_argument('-ct', '--conn-timeout', type=int, default=8)
    parser.add_argument('-rt', '--read-timeout', type=int, default=15)
    parser.add_argument('-q', '--quiet', action='store_true')
    parser.add_argument('--min-level', choices=['HIGH', 'MEDIUM', 'LOW'], default='LOW')
    parser.add_argument('--debug', action='store_true')
    parser.add_argument('--no-wait', action='store_true')
    args = parser.parse_args()
    # ------------------------------------------------------------------------------------------------------------------
    if args.fingerfile:
        args.fingerfile = resolve_file_path(args.fingerfile)
    if args.alive:
        args.alive = resolve_file_path(args.alive)
    if args.list:
        args.list = resolve_file_path(args.list)
    if args.output:
        args.output = resolve_file_path(args.output)
    if args.output_live:
        args.output_live = resolve_file_path(args.output_live)
    # ------------------------------------------------------------------------------------------------------------------
    urls_dir, finger_dir = ensure_output_dirs()
    # ------------------------------------------------------------------------------------------------------------------
    live_output_file = None
    if args.output_live:
        live_output_file = os.path.join(urls_dir, os.path.basename(args.output_live))
        os.makedirs(os.path.dirname(live_output_file), exist_ok=True)
    # ------------------------------------------------------------------------------------------------------------------
    finger_output_file = None
    if args.output:
        finger_output_file = os.path.join(finger_dir, os.path.basename(args.output))
        os.makedirs(os.path.dirname(finger_output_file), exist_ok=True)
    # ------------------------------------------------------------------------------------------------------------------
    if not args.alive and not args.list:
        print('\033[36m[*] 请指定 -a (存活探测) 或 -l (指纹识别) 参数\033[0m', file=sys.stderr)
        sys.exit(1)
    if args.alive and args.list and args.alive == args.list:
        print('\033[31m[!] -a 和 -l 不能指向同一个文件\033[0m', file=sys.stderr)
        sys.exit(1)
    if args.list and not args.fingerfile:
        print('\033[31m[!] 使用 -l 进行指纹识别必须指定 -f 指纹库文件\033[0m', file=sys.stderr)
        sys.exit(1)
    # ------------------------------------------------------------------------------------------------------------------
    db = None
    if args.fingerfile and args.list:
        db = FingerDB()
        finger_files = [resolve_file_path(f.strip()) for f in args.fingerfile.split(',')]
        for f_path in finger_files:
            try:
                if not os.path.exists(f_path):
                    print(f'\033[31m[!] 指纹库文件不存在: {f_path}\033[0m', file=sys.stderr)
                    sys.exit(1)
                db.load_yaml_file(f_path)
                if not args.quiet:
                    print(f'\033[32m[*] 加载 {f_path} 完成，共 {len(db.rules)} 条规则\033[0m', file=sys.stderr)
            except Exception as e:
                print(f'\033[31m[!] 加载 {f_path} 失败: {e}\033[0m', file=sys.stderr)
                sys.exit(1)
    # ------------------------------------------------------------------------------------------------------------------
    session = requests.Session()
    retry = Retry(total=0)
    adapter = HTTPAdapter(max_retries=retry, pool_maxsize=args.threads, pool_connections=args.threads)
    session.mount('http://', adapter)
    session.mount('https://', adapter)
    session.verify = False
    # ------------------------------------------------------------------------------------------------------------------
    # 域名探测
    alive_urls = []
    alive_count = 0
    dead_count = 0
    start_time = None
    target_urls = []
    if args.alive:
        if not args.quiet:
            print(f'\n\033[34m[*] 开始域名探测，文件: {args.alive}\033[0m', file=sys.stderr)
        try:
            target_urls = load_urls_file(args.alive)
        except FileNotFoundError as e:
            print(f'\033[31m[!] {e}\033[0m', file=sys.stderr)
            sys.exit(1)
        if not args.quiet:
            print(f'\033[32m[*] 共加载 {len(target_urls)} 个目标\033[0m', file=sys.stderr)
        # --------------------------------------------------------------------------------------------------------------
        start_time = time.time()
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            futures = {executor.submit(check_alive, url, session, args.conn_timeout, args.read_timeout): url for url in
                       target_urls}
            for future in as_completed(futures):
                if stop_flag:
                    executor.shutdown(wait=False, cancel_futures=True)
                    break
                url = futures[future]
                status, title, is_alive = future.result()
                if is_alive:
                    alive_urls.append(url)
                    alive_count += 1
                    if status == 200:
                        status_show = f'\033[32m{status}\033[0m'
                    elif status is None:
                        status_show = '\033[33m超时\033[0m'
                    else:
                        status_show = f'\033[33m{status}\033[0m'
                    alive_status = '[\033[32m存活\033[0m]'
                else:
                    dead_count += 1
                    if status == 404:
                        status_show = f'\033[31m{status}\033[0m'
                    else:
                        status_show = '\033[31m连接失败\033[0m'
                    alive_status = '[\033[31m死亡\033[0m]'
                title_display = title if title else "无"
                if args.debug and not args.quiet:
                    print(f'[DEBUG] URL: {url}, Status: {status}, Title: "{title}"', file=sys.stderr)
                print(
                    f'[*]\033[33m域名\033[0m[\033[33m{url}\033[0m] -> \033[33m响应\033[0m[{status_show}] -> \033[33m标题\033[0m[{title_display[:50]}] -> {alive_status}')
        # --------------------------------------------------------------------------------------------------------------
        if live_output_file and alive_urls:
            with open(live_output_file, 'w', encoding='utf-8') as f:
                for url in alive_urls:
                    f.write(url + '\n')
            if not args.quiet:
                print(f'\033[32m[*] 存活域名已保存至: {live_output_file}\033[0m', file=sys.stderr)
    # ------------------------------------------------------------------------------------------------------------------
    # 指纹识别
    if args.list:
        scan_urls = set()
        try:
            list_urls = load_urls_file(args.list)
        except FileNotFoundError as e:
            print(f'\033[31m[!] {e}\033[0m', file=sys.stderr)
            sys.exit(1)
        scan_urls.update(list_urls)
        if alive_urls:
            scan_urls.update(alive_urls)
        # --------------------------------------------------------------------------------------------------------------
        if not scan_urls:
            print('\033[36m[*] 没有可扫描的 URL\033[0m', file=sys.stderr)
            if not args.no_wait:
                wait_exit()
            sys.exit(0)
        # --------------------------------------------------------------------------------------------------------------
        print(f'\n\033[34m{"=" * 100}\033[0m')
        print(f'\033[35m指纹扫描结果 (最低威胁等级: {args.min_level})\033[0m')
        print(f'\033[34m{"=" * 100}\033[0m')
        # --------------------------------------------------------------------------------------------------------------
        results = []
        high_count = medium_count = low_count = fail_count = 0
        start_time_fp = time.time()
        # --------------------------------------------------------------------------------------------------------------
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            futures = {executor.submit(scan_single_finger, url, db, args.min_level, session, args.conn_timeout, args.read_timeout): url for url in scan_urls}
            for future in as_completed(futures):
                if stop_flag:
                    executor.shutdown(wait=False, cancel_futures=True)
                    print('[!] 正在退出...', file=sys.stderr)
                    break
                url, matched_rules, title, status = future.result()
                if args.debug and not args.quiet:
                    print(f'[DEBUG] 完成: {url}', file=sys.stderr)
                # ------------------------------------------------------------------------------------------------------
                if not matched_rules:
                    # 未匹配指纹
                    threat_display = '未匹配'
                    finger_str_display = '无'
                    # 纯文本行（用于写入文件）
                    output_line = f'[*]域名[{url}] -> 响应[{status}] -> 标题[{title[:50] if title else "无"}] -> 指纹识别[无] -> 威胁[未匹配]'
                    # 带颜色的控制台输出
                    colored_line = f'[*]\033[33m域名\033[0m[\033[33m{url}\033[0m] -> \033[33m响应\033[0m[\033[32m{status}\033[0m] -> \033[33m标题\033[0m[{title[:50] if title else "无"}] -> \033[33m指纹识别\033[0m[\033[32m无\033[0m] -> \033[33m威胁\033[0m[未匹配]'
                    fail_count += 1
                else:
                    # 去重
                    seen = set()
                    unique_rules = []
                    for rule in matched_rules:
                        if rule.name not in seen:
                            seen.add(rule.name)
                            unique_rules.append(rule)
                    # --------------------------------------------------------------------------------------------------
                    levels = [r.threat_level for r in unique_rules]
                    high_count += levels.count('HIGH')
                    medium_count += levels.count('MEDIUM')
                    low_count += levels.count('LOW')
                    # --------------------------------------------------------------------------------------------------
                    if 'HIGH' in levels:
                        threat_display = '高危'
                    elif 'MEDIUM' in levels:
                        threat_display = '中危'
                    else:
                        threat_display = '低危'
                    # --------------------------------------------------------------------------------------------------
                    all_names = [r.name for r in unique_rules]
                    MAX_DISPLAY = 10
                    if len(all_names) > MAX_DISPLAY:
                        short_names = all_names[:MAX_DISPLAY]
                        finger_str_display = ', '.join(short_names) + f' ... (+{len(all_names) - MAX_DISPLAY})'
                    else:
                        finger_str_display = ', '.join(all_names)
                    # --------------------------------------------------------------------------------------------------
                    # 纯文本行（用于写入文件）
                    output_line = f'[*]域名[{url}] -> 响应[{status}] -> 标题[{title[:50] if title else "无"}] -> 指纹识别[{finger_str_display}] -> 威胁[{threat_display}]'
                    # 带颜色的控制台输出
                    if threat_display == '高危':
                        colored_line = f'[*]\033[33m域名\033[0m[\033[33m{url}\033[0m] -> \033[33m响应\033[0m[\033[32m{status}\033[0m] -> \033[33m标题\033[0m[{title[:50] if title else "无"}] -> \033[33m指纹识别\033[0m[{colorize(finger_str_display, "HIGH")}] -> \033[33m威胁\033[0m[{colorize("高危", "HIGH")}]'
                    elif threat_display == '中危':
                        colored_line = f'[*]\033[33m域名\033[0m[\033[33m{url}\033[0m] -> \033[33m响应\033[0m[\033[32m{status}\033[0m] -> \033[33m标题\033[0m[{title[:50] if title else "无"}] -> \033[33m指纹识别\033[0m[{colorize(finger_str_display, "MEDIUM")}] -> \033[33m威胁\033[0m[{colorize("中危", "MEDIUM")}]'
                    else:  # 低危
                        colored_line = f'[*]\033[33m域名\033[0m[\033[33m{url}\033[0m] -> \033[33m响应\033[0m[\033[32m{status}\033[0m] -> \033[33m标题\033[0m[{title[:50] if title else "无"}] -> \033[33m指纹识别\033[0m[{colorize(finger_str_display, "LOW")}] -> \033[33m威胁\033[0m[{colorize("低危", "LOW")}]'
                # 控制台输出带颜色的行
                print(colored_line)
                # 收集纯文本行用于保存到文件
                results.append(output_line)
        # --------------------------------------------------------------------------------------------------------------
        elapsed_fp = time.time() - start_time_fp
        print(f'\n\033[34m{"-" * 100}\033[0m')
        print(
            f'[*] 总目标: {len(scan_urls)} | \033[33m高危\033[0m: \033[31m{high_count}\033[0m | \033[33m中危\033[0m: \033[33m{medium_count}\033[0m | \033[33m低危\033[0m: \033[32m{low_count}\033[0m | 未匹配: {fail_count}')
        print(f'[*] 耗时: {elapsed_fp:.2f} 秒 | 线程: {args.threads}')
        print(f'\033[34m{"-" * 100}\033[0m')
        # --------------------------------------------------------------------------------------------------------------
        if finger_output_file and results:
            with open(finger_output_file, 'w', encoding='utf-8') as f:
                for line in results:
                    f.write(line + '\n')
            if not args.quiet:
                print(f'[*] 指纹识别结果已保存到: {finger_output_file}', file=sys.stderr)
    # ------------------------------------------------------------------------------------------------------------------
    if args.alive and target_urls:
        elapsed_live = time.time() - start_time if start_time else 0
        print(f'\n\033[34m{"-" * 100}\033[0m')
        print(
            f'[*] 域名探测结果: 总目标: {len(target_urls)} | \033[33m存活\033[0m: \033[32m{alive_count}\033[0m | \033[33m死亡\033[0m: \033[31m{dead_count}\033[0m')
        print(f'[*] 耗时: {elapsed_live:.2f} 秒')
        print(f'\033[34m{"-" * 100}\033[0m')
    # ------------------------------------------------------------------------------------------------------------------
    if not args.no_wait:
        wait_exit()
# ----------------------------------------------------------------------------------------------------------------------
if __name__ == '__main__':
    main()