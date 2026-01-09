#!/usr/bin/env python3
"""
External Penetration Testing Scanner - Technology-Aware Edition

A comprehensive external reconnaissance and vulnerability scanning tool
for web applications. Features intelligent technology detection that
automatically identifies the running stack (FastAPI, Django, Spring, 
WordPress, Next.js, etc.) and runs specialized security checks.

SUPPORTED TECHNOLOGIES:
    Python:     FastAPI, Flask, Django
    JavaScript: Express.js, Next.js, Nuxt.js, NestJS
    PHP:        Laravel, Symfony, WordPress, Drupal, Joomla
    Ruby:       Ruby on Rails
    Java:       Spring Boot, Apache Tomcat, Jetty
    Go:         Gin, standard Go servers
    .NET:       ASP.NET, ASP.NET Core
    Servers:    Nginx, Apache, IIS
    CDN/Proxy:  Cloudflare, CloudFront, Vercel, Netlify
    Hosting:    Railway, Heroku, AWS
    API:        GraphQL, Swagger/OpenAPI

FEATURES:
    - Technology fingerprinting via headers, body patterns, and path probing
    - Intelligent check selection based on detected stack
    - Client vs. Server app detection (skips irrelevant checks)
    - 400+ technology-specific security paths checked
    - Severity-based findings with actionable recommendations

Usage:
    python scan.py flowmyna.dev
    python scan.py --skip-udp --skip-nikto int.flowmyna.dev
    python scan.py -o ./reports auth.flowmyna.dev
    
Output:
    Creates a report file with the domain name and timestamp:
    - flowmyna_dev_scan_20251209_100443.txt
"""

import argparse
import subprocess
import re
import sys
import json
from datetime import datetime
from typing import List, Tuple, Optional, Dict, Any
import os


# =============================================================================
# CONFIGURATION
# =============================================================================

# Security headers to check for
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
]

# =============================================================================
# TECHNOLOGY FINGERPRINTING SIGNATURES
# =============================================================================
# Each technology has:
#   - headers: dict of header_name -> expected_value ("*" means any value)
#   - body_patterns: list of strings to search for in response body
#   - probe_paths: list of paths that indicate this tech if they return 200/401/403

TECH_SIGNATURES = {
    # Python Frameworks
    "fastapi": {
        "headers": {},
        "body_patterns": ["swagger-ui", "openapi", "redoc", "fastapi"],
        "probe_paths": ["/docs", "/openapi.json"],
    },
    "flask": {
        "headers": {"server": "Werkzeug"},
        "body_patterns": ["werkzeug", "flask"],
        "probe_paths": [],
    },
    "django": {
        "headers": {},
        "body_patterns": ["csrfmiddlewaretoken", "django", "__admin_media_prefix__"],
        "probe_paths": ["/admin/login/"],
    },
    
    # JavaScript/Node Frameworks
    "express": {
        "headers": {"x-powered-by": "Express"},
        "body_patterns": [],
        "probe_paths": [],
    },
    "nextjs": {
        "headers": {"x-powered-by": "Next.js", "x-nextjs-cache": "*"},
        "body_patterns": ["/_next/", "__NEXT_DATA__", "_next/static"],
        "probe_paths": [],
    },
    "nuxtjs": {
        "headers": {},
        "body_patterns": ["__nuxt", "_nuxt/", "nuxt"],
        "probe_paths": [],
    },
    "nestjs": {
        "headers": {},
        "body_patterns": [],
        "probe_paths": ["/api", "/graphql"],  # Common NestJS patterns
    },
    
    # PHP Frameworks
    "php": {
        "headers": {"x-powered-by": "PHP"},
        "body_patterns": [],
        "probe_paths": [],
    },
    "laravel": {
        "headers": {},
        "body_patterns": ["laravel_session", "laravel", "csrf_token"],
        "probe_paths": ["/telescope"],
    },
    "symfony": {
        "headers": {},
        "body_patterns": ["symfony"],
        "probe_paths": ["/_profiler/", "/_wdt/"],
    },
    "wordpress": {
        "headers": {},
        "body_patterns": ["wp-content", "wp-includes", "wordpress", "wp-json"],
        "probe_paths": ["/wp-admin/", "/wp-login.php", "/xmlrpc.php"],
    },
    "drupal": {
        "headers": {"x-generator": "Drupal", "x-drupal-cache": "*"},
        "body_patterns": ["drupal", "sites/default/files"],
        "probe_paths": ["/user/login", "/admin/config"],
    },
    "joomla": {
        "headers": {},
        "body_patterns": ["joomla", "/media/jui/", "com_content"],
        "probe_paths": ["/administrator/"],
    },
    
    # Ruby Frameworks
    "rails": {
        "headers": {"x-powered-by": "Phusion Passenger", "x-runtime": "*", "x-request-id": "*"},
        "body_patterns": ["csrf-token", "rails", "turbolinks"],
        "probe_paths": ["/rails/info/routes"],
    },
    
    # Java Frameworks
    "spring": {
        "headers": {},
        "body_patterns": ["springframework", "spring"],
        "probe_paths": ["/actuator", "/actuator/health"],
    },
    "tomcat": {
        "headers": {"server": "Apache-Coyote"},
        "body_patterns": ["apache tomcat"],
        "probe_paths": ["/manager/html", "/host-manager/html"],
    },
    "jetty": {
        "headers": {"server": "Jetty"},
        "body_patterns": [],
        "probe_paths": [],
    },
    
    # Go Frameworks
    "go": {
        "headers": {},
        "body_patterns": [],
        "probe_paths": ["/debug/pprof/"],
    },
    "gin": {
        "headers": {},
        "body_patterns": ["gin-gonic"],
        "probe_paths": [],
    },
    
    # .NET Frameworks
    "aspnet": {
        "headers": {"x-powered-by": "ASP.NET", "x-aspnet-version": "*", "x-aspnetmvc-version": "*"},
        "body_patterns": ["__viewstate", "__eventvalidation", "asp.net"],
        "probe_paths": ["/elmah.axd", "/trace.axd"],
    },
    "aspnetcore": {
        "headers": {"server": "Kestrel"},
        "body_patterns": ["blazor", "_framework/blazor"],
        "probe_paths": [],
    },
    
    # Web Servers
    "nginx": {
        "headers": {"server": "nginx"},
        "body_patterns": [],
        "probe_paths": ["/nginx_status"],
    },
    "apache": {
        "headers": {"server": "Apache"},
        "body_patterns": [],
        "probe_paths": ["/server-status", "/server-info"],
    },
    "iis": {
        "headers": {"server": "Microsoft-IIS"},
        "body_patterns": [],
        "probe_paths": [],
    },
    
    # CDN/Proxy
    "cloudflare": {
        "headers": {"server": "cloudflare", "cf-ray": "*"},
        "body_patterns": [],
        "probe_paths": [],
    },
    "cloudfront": {
        "headers": {"x-cache": "*cloudfront*", "via": "*cloudfront*"},
        "body_patterns": [],
        "probe_paths": [],
    },
    "vercel": {
        "headers": {"x-vercel-id": "*", "server": "Vercel"},
        "body_patterns": [],
        "probe_paths": [],
    },
    "netlify": {
        "headers": {"server": "Netlify", "x-nf-request-id": "*"},
        "body_patterns": [],
        "probe_paths": [],
    },
    
    # Hosting Platforms
    "railway": {
        "headers": {"x-railway-edge": "*", "x-railway-request-id": "*"},
        "body_patterns": [],
        "probe_paths": [],
    },
    "heroku": {
        "headers": {"via": "*heroku*"},
        "body_patterns": [],
        "probe_paths": [],
    },
    "aws": {
        "headers": {"x-amz-cf-id": "*", "x-amz-cf-pop": "*"},
        "body_patterns": [],
        "probe_paths": [],
    },
    
    # GraphQL
    "graphql": {
        "headers": {},
        "body_patterns": ["graphql", "__schema"],
        "probe_paths": ["/graphql", "/graphiql", "/playground", "/altair"],
    },
    
    # API Documentation
    "swagger": {
        "headers": {},
        "body_patterns": ["swagger-ui", "swagger"],
        "probe_paths": ["/swagger-ui.html", "/swagger/", "/api-docs"],
    },
}

# =============================================================================
# TECHNOLOGY-SPECIFIC SECURITY PATHS
# =============================================================================
# Paths to probe for each detected technology, with severity and description

TECH_PATHS = {
    # FastAPI / Python
    "fastapi": {
        "paths": [
            ("/docs", "HIGH", "Swagger UI documentation exposed"),
            ("/redoc", "HIGH", "ReDoc documentation exposed"),
            ("/openapi.json", "CRITICAL", "OpenAPI schema exposed - reveals all API endpoints"),
            ("/.well-known/openapi.json", "CRITICAL", "OpenAPI schema exposed"),
        ],
        "skip_for_clients": True,  # Don't flag /docs on frontend apps
    },
    "flask": {
        "paths": [
            ("/console", "CRITICAL", "Werkzeug debug console exposed - allows code execution"),
            ("/__debugger__", "CRITICAL", "Flask debugger exposed"),
            ("/debug", "HIGH", "Debug endpoint exposed"),
        ],
        "skip_for_clients": False,
    },
    "django": {
        "paths": [
            ("/admin/", "MEDIUM", "Django admin panel accessible"),
            ("/admin/login/", "MEDIUM", "Django admin login page"),
            ("/__debug__/", "CRITICAL", "Django debug toolbar exposed"),
            ("/static/admin/", "LOW", "Django admin static files exposed"),
            ("/.env", "CRITICAL", "Environment file exposed"),
            ("/settings.py", "CRITICAL", "Django settings file exposed"),
            ("/debug/", "HIGH", "Debug mode indicators"),
        ],
        "skip_for_clients": False,
    },
    
    # Node.js / JavaScript
    "express": {
        "paths": [
            ("/package.json", "HIGH", "Package.json exposed - reveals dependencies"),
            ("/.env", "CRITICAL", "Environment file exposed"),
            ("/node_modules/", "MEDIUM", "Node modules directory accessible"),
            ("/npm-debug.log", "HIGH", "NPM debug log exposed"),
            ("/.npmrc", "HIGH", "NPM config exposed"),
            ("/server.js", "HIGH", "Server source code potentially exposed"),
            ("/app.js", "HIGH", "Application source code potentially exposed"),
        ],
        "skip_for_clients": False,
    },
    "nextjs": {
        "paths": [
            ("/_next/static/", "INFO", "Next.js static assets (normal)"),
            ("/api/", "INFO", "Next.js API routes"),
            ("/.next/", "HIGH", "Next.js build directory exposed"),
            ("/next.config.js", "HIGH", "Next.js config exposed"),
        ],
        "skip_for_clients": True,
    },
    "nuxtjs": {
        "paths": [
            ("/_nuxt/", "INFO", "Nuxt.js assets (normal)"),
            ("/nuxt.config.js", "HIGH", "Nuxt config exposed"),
            ("/.nuxt/", "HIGH", "Nuxt build directory exposed"),
        ],
        "skip_for_clients": True,
    },
    
    # PHP
    "php": {
        "paths": [
            ("/phpinfo.php", "CRITICAL", "PHP info page exposed - reveals server config"),
            ("/info.php", "CRITICAL", "PHP info page exposed"),
            ("/.env", "CRITICAL", "Environment file exposed"),
            ("/config.php", "CRITICAL", "Config file exposed"),
            ("/wp-config.php", "CRITICAL", "WordPress config exposed"),
            ("/configuration.php", "CRITICAL", "Joomla config exposed"),
            ("/.htaccess", "MEDIUM", "Apache config exposed"),
            ("/.htpasswd", "CRITICAL", "Password file exposed"),
            ("/composer.json", "MEDIUM", "Composer dependencies exposed"),
            ("/composer.lock", "MEDIUM", "Composer lock file exposed"),
            ("/vendor/", "HIGH", "Vendor directory exposed"),
        ],
        "skip_for_clients": False,
    },
    "laravel": {
        "paths": [
            ("/.env", "CRITICAL", "Laravel .env file exposed - contains secrets"),
            ("/storage/logs/laravel.log", "HIGH", "Laravel logs exposed"),
            ("/storage/", "MEDIUM", "Storage directory accessible"),
            ("/telescope", "HIGH", "Laravel Telescope debug tool exposed"),
            ("/horizon", "HIGH", "Laravel Horizon queue dashboard exposed"),
            ("/nova", "MEDIUM", "Laravel Nova admin panel"),
            ("/_debugbar/", "HIGH", "Laravel Debugbar exposed"),
            ("/vendor/", "MEDIUM", "Vendor directory exposed"),
            ("/artisan", "HIGH", "Artisan CLI script exposed"),
        ],
        "skip_for_clients": False,
    },
    "symfony": {
        "paths": [
            ("/_profiler/", "CRITICAL", "Symfony profiler exposed - reveals debug info"),
            ("/_wdt/", "HIGH", "Symfony web debug toolbar"),
            ("/app_dev.php", "CRITICAL", "Symfony dev front controller"),
            ("/config.yml", "CRITICAL", "Symfony config exposed"),
            ("/.env", "CRITICAL", "Environment file exposed"),
            ("/var/log/", "HIGH", "Symfony logs exposed"),
        ],
        "skip_for_clients": False,
    },
    "wordpress": {
        "paths": [
            ("/wp-config.php", "CRITICAL", "WordPress config file exposed"),
            ("/wp-config.php.bak", "CRITICAL", "WordPress config backup exposed"),
            ("/wp-config.php~", "CRITICAL", "WordPress config temp file exposed"),
            ("/wp-admin/", "MEDIUM", "WordPress admin accessible"),
            ("/wp-login.php", "MEDIUM", "WordPress login page"),
            ("/xmlrpc.php", "HIGH", "XML-RPC enabled - potential brute force vector"),
            ("/wp-json/wp/v2/users", "HIGH", "WordPress user enumeration via REST API"),
            ("/wp-includes/", "LOW", "WordPress includes directory"),
            ("/?author=1", "MEDIUM", "WordPress author enumeration"),
            ("/wp-content/debug.log", "HIGH", "WordPress debug log exposed"),
            ("/wp-content/uploads/", "LOW", "WordPress uploads directory"),
            ("/readme.html", "LOW", "WordPress version disclosure"),
            ("/license.txt", "LOW", "WordPress version disclosure"),
            ("/.wp-config.php.swp", "CRITICAL", "WordPress config swap file"),
        ],
        "skip_for_clients": False,
    },
    "drupal": {
        "paths": [
            ("/CHANGELOG.txt", "LOW", "Drupal version disclosure"),
            ("/core/CHANGELOG.txt", "LOW", "Drupal core version"),
            ("/user/login", "MEDIUM", "Drupal login page"),
            ("/admin/config", "MEDIUM", "Drupal admin config"),
            ("/sites/default/settings.php", "CRITICAL", "Drupal settings exposed"),
            ("/sites/default/files/", "LOW", "Drupal files directory"),
        ],
        "skip_for_clients": False,
    },
    "joomla": {
        "paths": [
            ("/configuration.php", "CRITICAL", "Joomla config exposed"),
            ("/administrator/", "MEDIUM", "Joomla admin panel"),
            ("/README.txt", "LOW", "Joomla version disclosure"),
            ("/htaccess.txt", "LOW", "Joomla htaccess template"),
        ],
        "skip_for_clients": False,
    },
    
    # Ruby
    "rails": {
        "paths": [
            ("/rails/info/routes", "HIGH", "Rails routes exposed - reveals all endpoints"),
            ("/rails/info/properties", "HIGH", "Rails properties exposed"),
            ("/rails/mailers", "HIGH", "Rails mailer previews exposed"),
            ("/.env", "CRITICAL", "Environment file exposed"),
            ("/config/database.yml", "CRITICAL", "Database config exposed"),
            ("/config/secrets.yml", "CRITICAL", "Rails secrets exposed"),
            ("/config/master.key", "CRITICAL", "Rails master key exposed"),
            ("/Gemfile", "MEDIUM", "Gemfile exposed - reveals dependencies"),
            ("/Gemfile.lock", "MEDIUM", "Gemfile.lock exposed"),
            ("/log/development.log", "HIGH", "Development log exposed"),
            ("/log/production.log", "HIGH", "Production log exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Java / Spring
    "spring": {
        "paths": [
            ("/actuator", "HIGH", "Spring Actuator base endpoint"),
            ("/actuator/health", "LOW", "Health endpoint (usually safe)"),
            ("/actuator/info", "LOW", "Info endpoint"),
            ("/actuator/env", "CRITICAL", "Environment endpoint - exposes config"),
            ("/actuator/configprops", "CRITICAL", "Config properties exposed"),
            ("/actuator/mappings", "HIGH", "URL mappings exposed"),
            ("/actuator/beans", "HIGH", "Spring beans exposed"),
            ("/actuator/heapdump", "CRITICAL", "Heap dump endpoint - memory exposure"),
            ("/actuator/threaddump", "HIGH", "Thread dump endpoint"),
            ("/actuator/loggers", "HIGH", "Loggers endpoint - can modify log levels"),
            ("/actuator/metrics", "MEDIUM", "Metrics endpoint"),
            ("/actuator/scheduledtasks", "MEDIUM", "Scheduled tasks exposed"),
            ("/actuator/httptrace", "HIGH", "HTTP trace endpoint"),
            ("/actuator/sessions", "HIGH", "Sessions endpoint"),
            ("/actuator/shutdown", "CRITICAL", "Shutdown endpoint - can stop application"),
            ("/actuator/jolokia", "CRITICAL", "Jolokia JMX endpoint"),
            ("/api-docs", "HIGH", "API documentation exposed"),
            ("/swagger-ui.html", "HIGH", "Swagger UI exposed"),
            ("/v2/api-docs", "HIGH", "Swagger v2 API docs"),
            ("/v3/api-docs", "HIGH", "Swagger v3 API docs"),
            ("/h2-console/", "CRITICAL", "H2 database console exposed"),
        ],
        "skip_for_clients": False,
    },
    "tomcat": {
        "paths": [
            ("/manager/html", "CRITICAL", "Tomcat Manager exposed"),
            ("/manager/status", "HIGH", "Tomcat status page"),
            ("/host-manager/html", "CRITICAL", "Tomcat Host Manager exposed"),
            ("/examples/", "MEDIUM", "Tomcat examples deployed"),
            ("/docs/", "LOW", "Tomcat documentation"),
            ("/WEB-INF/web.xml", "CRITICAL", "Web.xml exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Go
    "go": {
        "paths": [
            ("/debug/pprof/", "CRITICAL", "Go pprof profiling exposed"),
            ("/debug/pprof/cmdline", "CRITICAL", "Go command line exposed"),
            ("/debug/pprof/profile", "HIGH", "CPU profiling endpoint"),
            ("/debug/pprof/symbol", "HIGH", "Symbol lookup endpoint"),
            ("/debug/pprof/trace", "HIGH", "Execution trace endpoint"),
            ("/debug/pprof/heap", "CRITICAL", "Heap profile - memory exposure"),
            ("/debug/pprof/goroutine", "HIGH", "Goroutine stack dump"),
            ("/debug/vars", "HIGH", "Debug variables exposed"),
            ("/metrics", "MEDIUM", "Prometheus metrics"),
        ],
        "skip_for_clients": False,
    },
    
    # .NET
    "aspnet": {
        "paths": [
            ("/elmah.axd", "CRITICAL", "ELMAH error log exposed"),
            ("/trace.axd", "CRITICAL", "ASP.NET trace exposed"),
            ("/web.config", "CRITICAL", "Web.config exposed"),
            ("/Web.config", "CRITICAL", "Web.config exposed (case variant)"),
            ("/applicationhost.config", "CRITICAL", "IIS config exposed"),
            ("/.vs/", "HIGH", "Visual Studio directory exposed"),
            ("/bin/", "HIGH", "Bin directory exposed"),
            ("/App_Data/", "HIGH", "App_Data directory exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Web Servers
    "nginx": {
        "paths": [
            ("/nginx_status", "MEDIUM", "Nginx status page"),
            ("/nginx.conf", "CRITICAL", "Nginx config exposed"),
            ("/.nginx.conf", "CRITICAL", "Nginx config exposed"),
        ],
        "skip_for_clients": False,
    },
    "apache": {
        "paths": [
            ("/server-status", "HIGH", "Apache server status exposed"),
            ("/server-info", "HIGH", "Apache server info exposed"),
            ("/.htaccess", "MEDIUM", "htaccess file exposed"),
            ("/.htpasswd", "CRITICAL", "htpasswd file exposed"),
            ("/httpd.conf", "CRITICAL", "Apache config exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # GraphQL
    "graphql": {
        "paths": [
            ("/graphql", "INFO", "GraphQL endpoint"),
            ("/graphiql", "HIGH", "GraphiQL IDE exposed"),
            ("/playground", "HIGH", "GraphQL Playground exposed"),
            ("/altair", "HIGH", "Altair GraphQL client exposed"),
            ("/graphql/console", "HIGH", "GraphQL console exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # API Documentation
    "swagger": {
        "paths": [
            ("/swagger-ui.html", "HIGH", "Swagger UI exposed"),
            ("/swagger-ui/", "HIGH", "Swagger UI exposed"),
            ("/swagger/", "HIGH", "Swagger documentation"),
            ("/api-docs", "HIGH", "API docs exposed"),
            ("/api-docs/swagger.json", "HIGH", "Swagger JSON spec"),
            ("/api-docs/swagger.yaml", "HIGH", "Swagger YAML spec"),
            ("/swagger.json", "HIGH", "Swagger spec exposed"),
            ("/swagger.yaml", "HIGH", "Swagger spec exposed"),
            ("/openapi.json", "HIGH", "OpenAPI spec exposed"),
            ("/openapi.yaml", "HIGH", "OpenAPI spec exposed"),
            ("/v1/api-docs", "HIGH", "API v1 docs exposed"),
            ("/v2/api-docs", "HIGH", "API v2 docs exposed"),
            ("/v3/api-docs", "HIGH", "API v3 docs exposed"),
        ],
        "skip_for_clients": True,
    },
    
    # NestJS specific
    "nestjs": {
        "paths": [
            ("/api", "INFO", "NestJS API root"),
            ("/graphql", "MEDIUM", "GraphQL endpoint"),
            ("/swagger", "HIGH", "Swagger documentation exposed"),
            ("/swagger-json", "HIGH", "Swagger JSON spec"),
            ("/.env", "CRITICAL", "Environment file exposed"),
            ("/package.json", "HIGH", "Package.json exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Jetty specific  
    "jetty": {
        "paths": [
            ("/jolokia/", "CRITICAL", "Jolokia JMX exposed"),
            ("/jmx-console/", "CRITICAL", "JMX Console exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Cloudflare (usually fine, but check for misconfigs)
    "cloudflare": {
        "paths": [
            ("/cdn-cgi/trace", "INFO", "Cloudflare trace endpoint (informational)"),
        ],
        "skip_for_clients": True,
    },
    
    # Generic database exposure checks
    "database": {
        "paths": [
            ("/phpmyadmin/", "CRITICAL", "phpMyAdmin exposed"),
            ("/pma/", "CRITICAL", "phpMyAdmin (short path) exposed"),
            ("/mysql/", "CRITICAL", "MySQL admin exposed"),
            ("/adminer.php", "CRITICAL", "Adminer database tool exposed"),
            ("/adminer/", "CRITICAL", "Adminer database tool exposed"),
            ("/pgadmin/", "CRITICAL", "pgAdmin exposed"),
            ("/mongo-express/", "CRITICAL", "Mongo Express exposed"),
            ("/redis-commander/", "CRITICAL", "Redis Commander exposed"),
            ("/kibana/", "HIGH", "Kibana dashboard exposed"),
            ("/elasticsearch/", "CRITICAL", "Elasticsearch exposed"),
            ("/_search", "CRITICAL", "Elasticsearch search endpoint exposed"),
            ("/_cat/indices", "CRITICAL", "Elasticsearch indices exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # CI/CD and DevOps exposure
    "devops": {
        "paths": [
            ("/.travis.yml", "MEDIUM", "Travis CI config exposed"),
            ("/.circleci/config.yml", "MEDIUM", "CircleCI config exposed"),
            ("/.github/workflows/", "LOW", "GitHub Actions workflows visible"),
            ("/Jenkinsfile", "HIGH", "Jenkins pipeline exposed"),
            ("/Dockerfile", "MEDIUM", "Dockerfile exposed"),
            ("/docker-compose.yml", "HIGH", "Docker Compose file exposed"),
            ("/docker-compose.yaml", "HIGH", "Docker Compose file exposed"),
            ("/.dockerignore", "LOW", "Docker ignore file exposed"),
            ("/kubernetes/", "HIGH", "Kubernetes configs exposed"),
            ("/k8s/", "HIGH", "Kubernetes configs exposed"),
            ("/helm/", "HIGH", "Helm charts exposed"),
            ("/terraform/", "CRITICAL", "Terraform configs exposed"),
            ("/terraform.tfstate", "CRITICAL", "Terraform state file exposed"),
            ("/ansible/", "HIGH", "Ansible playbooks exposed"),
            ("/playbook.yml", "HIGH", "Ansible playbook exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Monitoring and logging exposure
    "monitoring": {
        "paths": [
            ("/grafana/", "HIGH", "Grafana dashboard exposed"),
            ("/prometheus/", "HIGH", "Prometheus exposed"),
            ("/prometheus/metrics", "HIGH", "Prometheus metrics exposed"),
            ("/zipkin/", "HIGH", "Zipkin tracing exposed"),
            ("/jaeger/", "HIGH", "Jaeger tracing exposed"),
            ("/sentry/", "MEDIUM", "Sentry dashboard exposed"),
            ("/newrelic/", "MEDIUM", "New Relic dashboard exposed"),
            ("/datadog/", "MEDIUM", "Datadog dashboard exposed"),
            ("/apm/", "MEDIUM", "APM dashboard exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Message queue exposure
    "queues": {
        "paths": [
            ("/rabbitmq/", "CRITICAL", "RabbitMQ management exposed"),
            ("/api/queues", "CRITICAL", "RabbitMQ API exposed"),
            ("/kafka-ui/", "HIGH", "Kafka UI exposed"),
            ("/akhq/", "HIGH", "AKHQ (Kafka) exposed"),
            ("/flower/", "HIGH", "Flower (Celery) dashboard exposed"),
            ("/bull-board/", "MEDIUM", "Bull Board (Node queues) exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Source control exposure
    "source_control": {
        "paths": [
            ("/.git/config", "CRITICAL", "Git config exposed - can reveal repo info"),
            ("/.git/HEAD", "CRITICAL", "Git HEAD exposed - confirms .git presence"),
            ("/.git/index", "CRITICAL", "Git index exposed - can reconstruct repo"),
            ("/.git/logs/HEAD", "CRITICAL", "Git logs exposed - shows commit history"),
            ("/.git/COMMIT_EDITMSG", "HIGH", "Git commit message exposed"),
            ("/.git/description", "LOW", "Git description exposed"),
            ("/.svn/entries", "CRITICAL", "SVN entries exposed"),
            ("/.svn/wc.db", "CRITICAL", "SVN database exposed"),
            ("/.hg/", "CRITICAL", "Mercurial repository exposed"),
            ("/.bzr/", "CRITICAL", "Bazaar repository exposed"),
            ("/CVS/Root", "CRITICAL", "CVS root exposed"),
            ("/CVS/Entries", "CRITICAL", "CVS entries exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Backup and archive files
    "backups": {
        "paths": [
            ("/backup/", "HIGH", "Backup directory accessible"),
            ("/backups/", "HIGH", "Backups directory accessible"),
            ("/backup.zip", "CRITICAL", "Backup archive exposed"),
            ("/backup.tar.gz", "CRITICAL", "Backup archive exposed"),
            ("/backup.sql", "CRITICAL", "Database backup exposed"),
            ("/backup.sql.gz", "CRITICAL", "Database backup exposed"),
            ("/database.sql", "CRITICAL", "Database dump exposed"),
            ("/dump.sql", "CRITICAL", "Database dump exposed"),
            ("/db.sql", "CRITICAL", "Database dump exposed"),
            ("/data.sql", "CRITICAL", "Database dump exposed"),
            ("/site.zip", "CRITICAL", "Site backup exposed"),
            ("/www.zip", "CRITICAL", "Web root backup exposed"),
            ("/htdocs.zip", "CRITICAL", "Htdocs backup exposed"),
            ("/public_html.zip", "CRITICAL", "Public HTML backup exposed"),
            ("/.bak", "HIGH", "Backup file exposed"),
            ("/old/", "MEDIUM", "Old files directory accessible"),
            ("/archive/", "MEDIUM", "Archive directory accessible"),
        ],
        "skip_for_clients": False,
    },
    
    # Common CMS/Framework admin panels
    "admin_panels": {
        "paths": [
            ("/admin/", "MEDIUM", "Admin panel accessible"),
            ("/admin/login", "MEDIUM", "Admin login page"),
            ("/administrator/", "MEDIUM", "Administrator panel"),
            ("/backend/", "MEDIUM", "Backend panel accessible"),
            ("/manager/", "MEDIUM", "Manager panel accessible"),
            ("/cpanel/", "HIGH", "cPanel exposed"),
            ("/plesk/", "HIGH", "Plesk exposed"),
            ("/webmail/", "MEDIUM", "Webmail accessible"),
            ("/roundcube/", "MEDIUM", "Roundcube webmail"),
            ("/squirrelmail/", "MEDIUM", "SquirrelMail webmail"),
        ],
        "skip_for_clients": False,
    },
    
    # Cloud provider specific
    "aws_specific": {
        "paths": [
            ("/.aws/credentials", "CRITICAL", "AWS credentials exposed"),
            ("/.aws/config", "CRITICAL", "AWS config exposed"),
            ("/aws-credentials", "CRITICAL", "AWS credentials file exposed"),
            ("/.s3cfg", "CRITICAL", "S3 config exposed"),
        ],
        "skip_for_clients": False,
    },
    
    # Secrets and credentials
    "credentials": {
        "paths": [
            ("/.env", "CRITICAL", "Environment file exposed"),
            ("/.env.local", "CRITICAL", "Local env file exposed"),
            ("/.env.development", "CRITICAL", "Development env file exposed"),
            ("/.env.production", "CRITICAL", "Production env file exposed"),
            ("/.env.staging", "CRITICAL", "Staging env file exposed"),
            ("/.env.backup", "CRITICAL", "Env backup file exposed"),
            ("/config/secrets.yml", "CRITICAL", "Secrets file exposed"),
            ("/secrets.json", "CRITICAL", "Secrets JSON exposed"),
            ("/credentials.json", "CRITICAL", "Credentials file exposed"),
            ("/credentials.xml", "CRITICAL", "Credentials XML exposed"),
            ("/private.key", "CRITICAL", "Private key exposed"),
            ("/id_rsa", "CRITICAL", "SSH private key exposed"),
            ("/id_dsa", "CRITICAL", "SSH private key exposed"),
            ("/.ssh/id_rsa", "CRITICAL", "SSH private key exposed"),
            ("/.ssh/id_dsa", "CRITICAL", "SSH private key exposed"),
            ("/.ssh/authorized_keys", "HIGH", "SSH authorized keys exposed"),
            ("/service-account.json", "CRITICAL", "GCP service account exposed"),
            ("/keyfile.json", "CRITICAL", "Key file exposed"),
            ("/api_key.txt", "CRITICAL", "API key file exposed"),
            ("/apikey.txt", "CRITICAL", "API key file exposed"),
        ],
        "skip_for_clients": False,
    },
}

# =============================================================================
# COMMON PATHS (Technology-agnostic)
# =============================================================================

# Auth/OAuth discovery paths
AUTH_PATHS = [
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/.well-known/jwks.json",
    "/oauth/authorize",
    "/oauth/token",
    "/auth/login",
    "/auth/callback",
    "/api/auth/session",
]

# Common API paths to probe
API_PATHS = [
    "/api",
    "/api/v1",
    "/api/v2",
    "/graphql",
    "/health",
    "/healthz",
    "/ready",
    "/metrics",
    "/status",
    "/version",
    "/ping",
]

# Common sensitive paths (always check regardless of tech)
SENSITIVE_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.git/config",
    "/.git/HEAD",
    "/.gitignore",
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.development",
    "/config.json",
    "/config.yml",
    "/config.yaml",
    "/package.json",
    "/package-lock.json",
    "/yarn.lock",
    "/composer.json",
    "/composer.lock",
    "/.htaccess",
    "/.htpasswd",
    "/server-status",
    "/debug",
    "/admin",
    "/backup/",
    "/backup.zip",
    "/backup.sql",
    "/database.sql",
    "/dump.sql",
    "/.svn/entries",
    "/.hg/",
    "/.bzr/",
    "/CVS/",
    "/.DS_Store",
    "/Thumbs.db",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/security.txt",
    "/.well-known/security.txt",
    "/humans.txt",
    "/test/",
    "/tests/",
    "/tmp/",
    "/temp/",
    "/logs/",
    "/log/",
    "/error.log",
    "/access.log",
    "/debug.log",
]


# =============================================================================
# UTILITY FUNCTIONS
# =============================================================================

def log(msg: str, level: str = "INFO"):
    """Print a timestamped log message to console."""
    timestamp = datetime.now().strftime("%H:%M:%S")
    prefix = {
        "INFO": "ℹ️ ",
        "SCAN": "🔍",
        "DONE": "✅",
        "WARN": "⚠️ ",
        "ERROR": "❌",
        "FOUND": "🎯",
    }.get(level, "  ")
    print(f"[{timestamp}] {prefix} {msg}")


def run_cmd(cmd: List[str], timeout: int = 600) -> Tuple[str, str, int]:
    """
    Run a shell command and return (stdout, stderr, returncode).
    Handles missing binaries gracefully.
    """
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
        )
        # Decode with error handling to cope with non-UTF-8 output (e.g., binary content)
        stdout = result.stdout.decode('utf-8', errors='replace')
        stderr = result.stderr.decode('utf-8', errors='replace')
        return stdout, stderr, result.returncode
    except FileNotFoundError:
        return "", f"ERROR: Command not found: {cmd[0]}\n", 127
    except subprocess.TimeoutExpired:
        return "", f"ERROR: Command timed out after {timeout}s: {' '.join(cmd)}\n", 124


def validate_domain(domain: str) -> bool:
    """Basic domain format validation."""
    # Remove any protocol prefix if accidentally included
    domain = re.sub(r'^https?://', '', domain)
    # Basic domain pattern
    pattern = r'^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    return bool(re.match(pattern, domain))


def clean_domain(domain: str) -> str:
    """Strip protocol and trailing slashes from domain input."""
    domain = re.sub(r'^https?://', '', domain)
    domain = domain.rstrip('/')
    return domain


def detect_target_type(domain: str) -> str:
    """
    Detect the likely type of target based on subdomain patterns.
    Returns: 'auth', 'api', 'client', or 'unknown'
    """
    domain_lower = domain.lower()
    
    if any(x in domain_lower for x in ['auth', 'login', 'sso', 'identity', 'oauth']):
        return 'auth'
    elif any(x in domain_lower for x in ['api', 'int', 'backend', 'server', 'gateway']):
        return 'api'
    elif any(x in domain_lower for x in ['app', 'www', 'web', 'client', 'frontend']):
        return 'client'
    else:
        # If it's the apex domain, likely a client/frontend
        if domain_lower.count('.') == 1:
            return 'client'
        return 'unknown'


# =============================================================================
# TECHNOLOGY FINGERPRINTING
# =============================================================================

def quick_probe(domain: str, path: str, protocol: str = "https") -> Optional[int]:
    """
    Quickly probe a path and return the HTTP status code.
    Returns None on error/timeout.
    """
    url = f"{protocol}://{domain}{path}"
    stdout, _, rc = run_cmd(
        ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "5", "-L", url],
        timeout=10
    )
    if rc == 0 and stdout.strip():
        try:
            return int(stdout.strip())
        except ValueError:
            return None
    return None


def fingerprint_technology(domain: str, protocol: str = "https") -> Tuple[List[str], Dict[str, str]]:
    """
    Detect technologies by checking headers, response body, and probing paths.
    
    Returns:
        Tuple of (detected_tech_list, header_dict)
        - detected_tech_list: list of technology keys (e.g., ['nextjs', 'cloudflare'])
        - header_dict: parsed HTTP headers from the response
    """
    detected = []
    headers = {}
    
    # 1. Fetch headers
    stdout_headers, _, rc_headers = run_cmd(
        ["curl", "-sI", "-m", "10", f"{protocol}://{domain}"],
        timeout=15
    )
    if rc_headers == 0 and stdout_headers:
        headers = parse_http_headers(stdout_headers)
    
    # 2. Fetch body
    stdout_body, _, _ = run_cmd(
        ["curl", "-s", "-m", "10", f"{protocol}://{domain}"],
        timeout=15
    )
    body_lower = stdout_body.lower() if stdout_body else ""
    
    # 3. Match against signatures
    for tech, sig in TECH_SIGNATURES.items():
        matched = False
        match_reason = ""
        
        # Check headers
        for header_name, expected in sig.get("headers", {}).items():
            header_lower = header_name.lower()
            if header_lower in headers:
                header_value = headers[header_lower].lower()
                if expected == "*":
                    matched = True
                    match_reason = f"header:{header_name}"
                    break
                elif expected.lower().startswith("*") and expected.lower().endswith("*"):
                    # Contains match
                    search_term = expected.lower().strip("*")
                    if search_term in header_value:
                        matched = True
                        match_reason = f"header:{header_name}~{expected}"
                        break
                elif expected.lower() in header_value:
                    matched = True
                    match_reason = f"header:{header_name}={expected}"
                    break
        
        # Check body patterns (only if not already matched)
        if not matched:
            for pattern in sig.get("body_patterns", []):
                if pattern.lower() in body_lower:
                    matched = True
                    match_reason = f"body:{pattern}"
                    break
        
        # Probe paths (only if not already matched, and tech has paths)
        if not matched and sig.get("probe_paths"):
            for path in sig["probe_paths"]:
                status = quick_probe(domain, path, protocol)
                if status in [200, 401, 403]:
                    matched = True
                    match_reason = f"path:{path}={status}"
                    break
        
        if matched:
            detected.append(tech)
    
    return detected, headers


def get_tech_display_name(tech: str) -> str:
    """Get a human-readable display name for a technology."""
    display_names = {
        "fastapi": "FastAPI",
        "flask": "Flask",
        "django": "Django",
        "express": "Express.js",
        "nextjs": "Next.js",
        "nuxtjs": "Nuxt.js",
        "nestjs": "NestJS",
        "php": "PHP",
        "laravel": "Laravel",
        "symfony": "Symfony",
        "wordpress": "WordPress",
        "drupal": "Drupal",
        "joomla": "Joomla",
        "rails": "Ruby on Rails",
        "spring": "Spring Boot",
        "tomcat": "Apache Tomcat",
        "jetty": "Jetty",
        "go": "Go",
        "gin": "Gin (Go)",
        "aspnet": "ASP.NET",
        "aspnetcore": "ASP.NET Core",
        "nginx": "Nginx",
        "apache": "Apache HTTP Server",
        "iis": "Microsoft IIS",
        "cloudflare": "Cloudflare",
        "cloudfront": "CloudFront",
        "vercel": "Vercel",
        "netlify": "Netlify",
        "railway": "Railway",
        "heroku": "Heroku",
        "aws": "AWS",
        "graphql": "GraphQL",
        "swagger": "Swagger/OpenAPI",
    }
    return display_names.get(tech, tech.title())


def is_client_tech(detected_tech: List[str]) -> bool:
    """Determine if the detected tech stack suggests a frontend/client app."""
    client_techs = {'nextjs', 'nuxtjs', 'react', 'vue', 'angular', 'vercel', 'netlify'}
    return bool(set(detected_tech) & client_techs)


def categorize_tech(detected_tech: List[str]) -> Dict[str, List[str]]:
    """Categorize detected technologies into groups."""
    categories = {
        "framework": [],
        "server": [],
        "cdn_proxy": [],
        "hosting": [],
        "api": [],
        "database": [],
    }
    
    framework_techs = {'fastapi', 'flask', 'django', 'express', 'nextjs', 'nuxtjs', 
                       'nestjs', 'laravel', 'symfony', 'rails', 'spring', 'gin',
                       'aspnet', 'aspnetcore'}
    server_techs = {'nginx', 'apache', 'iis', 'tomcat', 'jetty'}
    cdn_techs = {'cloudflare', 'cloudfront', 'vercel', 'netlify'}
    hosting_techs = {'railway', 'heroku', 'aws'}
    api_techs = {'graphql', 'swagger'}
    cms_techs = {'wordpress', 'drupal', 'joomla'}
    
    for tech in detected_tech:
        if tech in framework_techs or tech in cms_techs:
            categories["framework"].append(tech)
        elif tech in server_techs:
            categories["server"].append(tech)
        elif tech in cdn_techs:
            categories["cdn_proxy"].append(tech)
        elif tech in hosting_techs:
            categories["hosting"].append(tech)
        elif tech in api_techs:
            categories["api"].append(tech)
    
    return {k: v for k, v in categories.items() if v}


# =============================================================================
# REPORT WRITING
# =============================================================================

def write_section(f, title: str):
    """Write a section header to the report."""
    f.write("\n" + "=" * 80 + "\n")
    f.write(f"{title}\n")
    f.write("=" * 80 + "\n\n")


def write_subsection(f, title: str):
    """Write a subsection header to the report."""
    f.write(f"\n### {title} ###\n\n")


def write_command_block(f, description: str, cmd: List[str], timeout: int = 600) -> Tuple[str, str, int]:
    """
    Run a command and write its output to the report.
    Returns the (stdout, stderr, returncode) for further processing.
    """
    f.write(f"--- {description} ---\n")
    f.write(f"$ {' '.join(cmd)}\n\n")
    
    stdout, stderr, rc = run_cmd(cmd, timeout=timeout)
    f.write(f"[exit code: {rc}]\n\n")

    if stdout:
        f.write("STDOUT:\n")
        f.write(stdout)
        if not stdout.endswith("\n"):
            f.write("\n")
        f.write("\n")

    if stderr:
        f.write("STDERR:\n")
        f.write(stderr)
        if not stderr.endswith("\n"):
            f.write("\n")
        f.write("\n")

    f.write("-" * 80 + "\n\n")
    return stdout, stderr, rc


def write_finding(f, severity: str, title: str, details: str):
    """Write a finding/issue to the report."""
    f.write(f"[{severity.upper()}] {title}\n")
    f.write(f"  {details}\n\n")


# =============================================================================
# PARSING FUNCTIONS
# =============================================================================

def parse_open_tcp_ports(nmap_output: str) -> List[int]:
    """Parse open TCP ports from nmap output."""
    ports = []
    for line in nmap_output.splitlines():
        m = re.match(r"^(\d+)/tcp\s+open", line.strip())
        if m:
            try:
                ports.append(int(m.group(1)))
            except ValueError:
                continue
    return sorted(set(ports))


def parse_open_udp_ports(nmap_output: str) -> List[int]:
    """Parse open UDP ports from nmap output."""
    ports = []
    for line in nmap_output.splitlines():
        m = re.match(r"^(\d+)/udp\s+open", line.strip())
        if m:
            try:
                ports.append(int(m.group(1)))
            except ValueError:
                continue
    return sorted(set(ports))


def parse_http_headers(curl_output: str) -> Dict[str, str]:
    """Parse HTTP headers from curl -I output."""
    headers = {}
    for line in curl_output.splitlines():
        if ':' in line:
            key, _, value = line.partition(':')
            headers[key.strip().lower()] = value.strip()
    return headers


def parse_http_status(curl_output: str) -> Optional[int]:
    """Extract HTTP status code from curl output."""
    for line in curl_output.splitlines():
        m = re.match(r'^HTTP/[\d.]+\s+(\d+)', line)
        if m:
            return int(m.group(1))
    return None


# =============================================================================
# SCANNING MODULES
# =============================================================================

def scan_dns(f, domain: str):
    """Perform DNS reconnaissance."""
    write_subsection(f, "DNS RECONNAISSANCE")
    log(f"Running DNS reconnaissance for {domain}", "SCAN")
    
    # WHOIS lookup
    write_command_block(f, "WHOIS lookup", ["whois", domain], timeout=30)
    
    # DNS A records
    write_command_block(f, "DNS A records", ["dig", "+short", "A", domain], timeout=15)
    
    # DNS AAAA records
    write_command_block(f, "DNS AAAA records", ["dig", "+short", "AAAA", domain], timeout=15)
    
    # DNS MX records
    write_command_block(f, "DNS MX records", ["dig", "+short", "MX", domain], timeout=15)
    
    # DNS TXT records (often contain SPF, DKIM, verification tokens)
    write_command_block(f, "DNS TXT records", ["dig", "+short", "TXT", domain], timeout=15)
    
    # DNS NS records
    write_command_block(f, "DNS NS records", ["dig", "+short", "NS", domain], timeout=15)
    
    # DNS CNAME records
    write_command_block(f, "DNS CNAME records", ["dig", "+short", "CNAME", domain], timeout=15)
    
    # Check for CAA records (Certificate Authority Authorization)
    write_command_block(f, "DNS CAA records", ["dig", "+short", "CAA", domain], timeout=15)


def scan_ports_tcp(f, domain: str) -> List[int]:
    """Perform TCP port scanning and return list of open ports."""
    write_subsection(f, "TCP PORT SCANNING")
    log(f"Running TCP port scan for {domain}", "SCAN")
    
    # Initial fast scan (top 1000 ports)
    f.write("Running initial nmap TCP scan to discover open ports...\n\n")
    stdout_fast, stderr_fast, rc_fast = run_cmd(
        ["nmap", "-Pn", "-T4", "--open", domain], 
        timeout=300
    )

    f.write("--- Initial nmap scan (top 1000 TCP ports) ---\n")
    f.write(f"$ nmap -Pn -T4 --open {domain}\n\n")
    f.write(f"[exit code: {rc_fast}]\n\n")

    if stdout_fast:
        f.write("STDOUT:\n")
        f.write(stdout_fast)
        if not stdout_fast.endswith("\n"):
            f.write("\n")
        f.write("\n")
    if stderr_fast:
        f.write("STDERR:\n")
        f.write(stderr_fast)
        if not stderr_fast.endswith("\n"):
            f.write("\n")
        f.write("\n")

    f.write("-" * 80 + "\n\n")

    # Extract open TCP ports
    open_ports = parse_open_tcp_ports(stdout_fast)
    if open_ports:
        f.write(f"✓ Discovered open TCP ports: {', '.join(map(str, open_ports))}\n\n")
        log(f"Found {len(open_ports)} open TCP ports: {', '.join(map(str, open_ports))}", "FOUND")
    else:
        f.write("✗ No open TCP ports discovered in the fast scan.\n\n")
        log(f"No open TCP ports found on {domain}", "WARN")

    # Detailed scan on discovered ports
    if open_ports:
        log(f"Running detailed scan on {len(open_ports)} ports", "SCAN")
        ports_str = ",".join(map(str, open_ports))
        write_command_block(
            f,
            "Detailed nmap scan with scripts and version detection",
            ["nmap", "-Pn", "-sC", "-sV", "-p", ports_str, domain],
            timeout=600,
        )
    
    return open_ports


def scan_ports_udp(f, domain: str) -> List[int]:
    """Perform UDP port scanning (common ports only)."""
    write_subsection(f, "UDP PORT SCANNING")
    log(f"Running UDP port scan for {domain} (this may take a while)", "SCAN")
    
    # UDP scan on common ports only (full UDP scan takes too long)
    common_udp = "53,67,68,69,123,137,138,139,161,162,500,514,520,1194,1900,4500,5353"
    stdout, stderr, rc = run_cmd(
        ["nmap", "-Pn", "-sU", "-T4", "--open", "-p", common_udp, domain],
        timeout=300
    )
    
    f.write("--- UDP port scan (common ports) ---\n")
    f.write(f"$ nmap -Pn -sU -T4 --open -p {common_udp} {domain}\n\n")
    f.write(f"[exit code: {rc}]\n\n")

    if stdout:
        f.write("STDOUT:\n")
        f.write(stdout)
        if not stdout.endswith("\n"):
            f.write("\n")
        f.write("\n")
    if stderr:
        f.write("STDERR:\n")
        f.write(stderr)
        if not stderr.endswith("\n"):
            f.write("\n")
        f.write("\n")

    f.write("-" * 80 + "\n\n")
    
    open_ports = parse_open_udp_ports(stdout)
    if open_ports:
        f.write(f"✓ Discovered open UDP ports: {', '.join(map(str, open_ports))}\n\n")
        log(f"Found {len(open_ports)} open UDP ports", "FOUND")
    
    return open_ports


def scan_tls(f, domain: str, port: int = 443) -> List[str]:
    """Perform TLS/SSL analysis. Returns list of issues found."""
    write_subsection(f, f"TLS/SSL ANALYSIS (port {port})")
    log(f"Running TLS analysis for {domain}:{port}", "SCAN")
    
    issues = []
    
    # nmap ssl-enum-ciphers
    stdout, stderr, rc = run_cmd(
        ["nmap", "--script", "ssl-enum-ciphers", "-p", str(port), domain],
        timeout=120,
    )
    
    f.write("--- TLS cipher enumeration (nmap) ---\n")
    f.write(f"$ nmap --script ssl-enum-ciphers -p {port} {domain}\n\n")
    f.write(f"[exit code: {rc}]\n\n")
    
    if stdout:
        f.write("STDOUT:\n")
        f.write(stdout)
        if not stdout.endswith("\n"):
            f.write("\n")
        f.write("\n")
        
        # Check for deprecated TLS versions
        if "TLSv1.0:" in stdout:
            issues.append("TLS 1.0 is enabled (deprecated, vulnerable)")
            log(f"WARNING: TLS 1.0 enabled on {domain}", "WARN")
        if "TLSv1.1:" in stdout:
            issues.append("TLS 1.1 is enabled (deprecated, vulnerable)")
            log(f"WARNING: TLS 1.1 enabled on {domain}", "WARN")
        if "SSLv2" in stdout:
            issues.append("SSLv2 is enabled (CRITICAL - highly vulnerable)")
        if "SSLv3" in stdout:
            issues.append("SSLv3 is enabled (CRITICAL - POODLE vulnerable)")
    
    if stderr:
        f.write("STDERR:\n")
        f.write(stderr)
        if not stderr.endswith("\n"):
            f.write("\n")
        f.write("\n")
    
    f.write("-" * 80 + "\n\n")
    
    # Print TLS issues summary
    if issues:
        f.write("⚠️  TLS ISSUES DETECTED:\n")
        for issue in issues:
            f.write(f"  - {issue}\n")
        f.write("\n")
    
    # OpenSSL certificate check
    f.write("--- SSL Certificate Details (openssl) ---\n")
    f.write(f"$ echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | openssl x509 -noout -dates -subject -issuer\n\n")
    
    # Run openssl to get cert details using shell=True for piping
    try:
        cmd = f"echo | openssl s_client -connect {domain}:{port} -servername {domain} 2>/dev/null | openssl x509 -noout -dates -subject -issuer"
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        
        if result.stdout:
            f.write("Certificate Info:\n")
            f.write(result.stdout)
            f.write("\n")
        if result.returncode != 0 and result.stderr:
            f.write(f"Note: {result.stderr.strip()}\n")
    except subprocess.TimeoutExpired:
        f.write("Timeout getting certificate details\n")
    except Exception as e:
        f.write(f"Error running openssl: {e}\n")
    
    f.write("-" * 80 + "\n\n")
    
    # Additional detailed check
    write_command_block(
        f,
        "Check for deprecated TLS versions",
        ["nmap", "--script", "ssl-enum-ciphers", "-p", str(port), "--script-args", "ssl-enum-ciphers.rankedcipherlist", domain],
        timeout=120,
    )
    
    return issues


def scan_http_headers(f, domain: str, protocol: str = "https") -> Dict[str, Any]:
    """Check HTTP response headers for security issues."""
    write_subsection(f, f"HTTP HEADERS ANALYSIS ({protocol.upper()})")
    log(f"Checking HTTP headers for {protocol}://{domain}", "SCAN")
    
    results = {
        "status_code": None,
        "headers": {},
        "missing_security_headers": [],
        "findings": [],
    }
    
    # Fetch headers
    stdout, stderr, rc = run_cmd(
        ["curl", "-sI", "-m", "30", f"{protocol}://{domain}"],
        timeout=60
    )
    
    f.write(f"--- HTTP HEAD request ({protocol}://{domain}) ---\n")
    f.write(f"$ curl -sI {protocol}://{domain}\n\n")
    
    if stdout:
        f.write(stdout)
        f.write("\n")
        
        results["status_code"] = parse_http_status(stdout)
        results["headers"] = parse_http_headers(stdout)
        
        # Check for missing security headers
        f.write("\n--- Security Headers Analysis ---\n\n")
        headers_lower = {k.lower(): v for k, v in results["headers"].items()}
        
        for header in SECURITY_HEADERS:
            header_lower = header.lower()
            if header_lower in headers_lower:
                f.write(f"  ✓ {header}: {headers_lower[header_lower]}\n")
            else:
                f.write(f"  ✗ {header}: MISSING\n")
                results["missing_security_headers"].append(header)
        
        f.write("\n")
        
        # Check for information disclosure headers
        info_headers = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]
        disclosed = []
        for h in info_headers:
            if h in headers_lower:
                disclosed.append(f"{h}: {headers_lower[h]}")
        
        if disclosed:
            f.write("⚠️  Information Disclosure Headers:\n")
            for d in disclosed:
                f.write(f"    {d}\n")
            f.write("\n")
            results["findings"].append(("INFO", "Information disclosure in headers", disclosed))
    
    if stderr and rc != 0:
        f.write(f"STDERR:\n{stderr}\n")
    
    f.write("-" * 80 + "\n\n")
    
    # Also check HTTP (non-TLS) if we checked HTTPS
    if protocol == "https":
        f.write("--- HTTP to HTTPS redirect check ---\n")
        f.write(f"$ curl -sI -m 10 http://{domain}\n\n")
        stdout_http, _, _ = run_cmd(["curl", "-sI", "-m", "10", f"http://{domain}"], timeout=15)
        if stdout_http:
            f.write(stdout_http)
            f.write("\n")
            status = parse_http_status(stdout_http)
            if status and status in [301, 302, 307, 308]:
                f.write("✓ HTTP redirects to HTTPS (good)\n")
            elif status and status == 200:
                f.write("⚠️  HTTP serves content without redirect to HTTPS\n")
                results["findings"].append(("MEDIUM", "No HTTP to HTTPS redirect", "Site accessible over HTTP"))
        f.write("-" * 80 + "\n\n")
    
    return results


def fetch_content(domain: str, path: str, protocol: str = "https", max_size: int = 10000) -> Optional[str]:
    """Fetch the content of a URL, limited to max_size bytes."""
    url = f"{protocol}://{domain}{path}"
    stdout, _, rc = run_cmd(
        ["curl", "-s", "-m", "10", "--max-filesize", str(max_size), url],
        timeout=15
    )
    if rc == 0 and stdout:
        return stdout
    return None


def probe_paths(f, domain: str, paths: List[str], description: str, protocol: str = "https", fetch_accessible: bool = False):
    """Probe a list of paths and report which ones are accessible."""
    write_subsection(f, description)
    log(f"Probing {len(paths)} paths on {domain}", "SCAN")
    
    f.write(f"Probing paths on {protocol}://{domain}\n\n")
    
    accessible = []
    
    for path in paths:
        url = f"{protocol}://{domain}{path}"
        stdout, _, rc = run_cmd(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "10", url],
            timeout=15
        )
        
        try:
            status = int(stdout.strip()) if stdout.strip() else 0
        except ValueError:
            status = 0
        
        if status == 200:
            f.write(f"  [200] ✓ {path} - ACCESSIBLE\n")
            accessible.append((path, status))
            log(f"Found accessible path: {path}", "FOUND")
        elif status in [301, 302, 307, 308]:
            f.write(f"  [{status}] → {path} - Redirect\n")
        elif status == 401:
            f.write(f"  [401] 🔒 {path} - Auth required\n")
            accessible.append((path, status))
        elif status == 403:
            f.write(f"  [403] ⛔ {path} - Forbidden\n")
        elif status == 404:
            f.write(f"  [404]   {path} - Not found\n")
        elif status >= 500:
            f.write(f"  [{status}] ⚠️  {path} - Server error\n")
        else:
            f.write(f"  [{status}]   {path}\n")
    
    f.write("\n")
    
    if accessible:
        f.write(f"Summary: {len(accessible)} potentially interesting paths found\n")
        for path, status in accessible:
            f.write(f"  - {path} ({status})\n")
        
        # Fetch content of accessible sensitive files
        if fetch_accessible:
            f.write("\n--- Content of Accessible Files ---\n\n")
            for path, status in accessible:
                if status == 200:
                    content = fetch_content(domain, path, protocol)
                    if content:
                        f.write(f">>> {path} <<<\n")
                        # Truncate very long content
                        if len(content) > 5000:
                            f.write(content[:5000])
                            f.write(f"\n... [TRUNCATED - {len(content)} bytes total] ...\n")
                        else:
                            f.write(content)
                        if not content.endswith("\n"):
                            f.write("\n")
                        f.write("\n")
    
    f.write("-" * 80 + "\n\n")
    
    return accessible


def probe_tech_paths(
    f, 
    domain: str, 
    tech: str, 
    protocol: str = "https",
    is_client: bool = False,
    fetch_accessible: bool = True
) -> List[Tuple[str, str, str]]:
    """
    Probe technology-specific paths and return findings.
    
    Args:
        f: File handle for report
        domain: Target domain
        tech: Technology key (e.g., 'spring', 'django')
        protocol: HTTP or HTTPS
        is_client: Whether this appears to be a frontend/client app
        fetch_accessible: Whether to fetch content of accessible files
        
    Returns:
        List of (severity, path, description) tuples for findings
    """
    if tech not in TECH_PATHS:
        return []
    
    tech_config = TECH_PATHS[tech]
    paths_config = tech_config.get("paths", [])
    skip_for_clients = tech_config.get("skip_for_clients", False)
    
    # Skip certain checks for client-side apps
    if is_client and skip_for_clients:
        f.write(f"\n[Skipping {get_tech_display_name(tech)} checks - client-side framework detected]\n\n")
        return []
    
    if not paths_config:
        return []
    
    display_name = get_tech_display_name(tech)
    write_subsection(f, f"{display_name.upper()} SECURITY CHECKS")
    log(f"Running {display_name} specific security checks on {domain}", "SCAN")
    
    f.write(f"Technology detected: {display_name}\n")
    f.write(f"Probing {len(paths_config)} technology-specific paths...\n\n")
    
    findings = []
    accessible = []
    
    for path_entry in paths_config:
        if len(path_entry) == 3:
            path, severity, description = path_entry
        else:
            path = path_entry[0]
            severity = "MEDIUM"
            description = f"Potentially sensitive path accessible"
        
        url = f"{protocol}://{domain}{path}"
        stdout, _, rc = run_cmd(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "10", url],
            timeout=15
        )
        
        try:
            status = int(stdout.strip()) if stdout.strip() else 0
        except ValueError:
            status = 0
        
        # Severity icon
        sev_icon = {
            "CRITICAL": "🔴",
            "HIGH": "🟠",
            "MEDIUM": "🟡",
            "LOW": "🔵",
            "INFO": "ℹ️"
        }.get(severity, "•")
        
        if status == 200:
            f.write(f"  [200] {sev_icon} {path} - ACCESSIBLE - {description}\n")
            findings.append((severity, path, description))
            accessible.append((path, status, severity, description))
            log(f"[{severity}] Found: {path} - {description}", "FOUND")
        elif status in [301, 302, 307, 308]:
            f.write(f"  [{status}] → {path} - Redirect\n")
        elif status == 401:
            f.write(f"  [401] 🔒 {path} - Auth required (endpoint exists)\n")
            # Auth-required endpoints might still be a finding for some cases
            if severity in ["CRITICAL", "HIGH"]:
                findings.append(("MEDIUM", path, f"{description} (requires auth)"))
        elif status == 403:
            f.write(f"  [403] ⛔ {path} - Forbidden (endpoint exists but blocked)\n")
        elif status == 404:
            f.write(f"  [404]   {path} - Not found\n")
        elif status >= 500:
            f.write(f"  [{status}] ⚠️  {path} - Server error\n")
        else:
            f.write(f"  [{status}]   {path}\n")
    
    f.write("\n")
    
    # Summary
    if findings:
        f.write(f"⚠️  {len(findings)} SECURITY ISSUES FOUND:\n")
        
        # Sort by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sorted_findings = sorted(findings, key=lambda x: severity_order.get(x[0], 5))
        
        for severity, path, desc in sorted_findings:
            sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "ℹ️"}.get(severity, "•")
            f.write(f"  {sev_icon} [{severity}] {path}: {desc}\n")
        f.write("\n")
    else:
        f.write(f"✓ No significant {display_name} security issues found\n\n")
    
    # Fetch content of accessible critical/high severity paths
    if fetch_accessible and accessible:
        critical_accessible = [(p, s, sev, d) for p, s, sev, d in accessible if sev in ["CRITICAL", "HIGH"]]
        if critical_accessible:
            f.write("--- Content of Critical/High Severity Accessible Paths ---\n\n")
            for path, status, severity, desc in critical_accessible:
                if status == 200:
                    content = fetch_content(domain, path, protocol)
                    if content:
                        f.write(f">>> {path} (Severity: {severity}) <<<\n")
                        # Truncate very long content
                        if len(content) > 3000:
                            f.write(content[:3000])
                            f.write(f"\n... [TRUNCATED - {len(content)} bytes total] ...\n")
                        else:
                            f.write(content)
                        if not content.endswith("\n"):
                            f.write("\n")
                        f.write("\n")
    
    f.write("-" * 80 + "\n\n")
    
    return findings


def run_all_tech_checks(
    f,
    domain: str,
    detected_tech: List[str],
    protocol: str = "https",
    target_type: str = "unknown"
) -> List[Tuple[str, str]]:
    """
    Run all technology-specific security checks based on detected technologies.
    
    Args:
        f: File handle for report
        domain: Target domain
        detected_tech: List of detected technology keys
        protocol: HTTP or HTTPS
        target_type: Type of target ('client', 'api', 'auth', 'unknown')
        
    Returns:
        List of (severity, description) tuples for all findings
    """
    all_findings = []
    is_client = is_client_tech(detected_tech) or target_type == 'client'
    
    # Track which techs we've already checked to avoid duplicates
    checked_techs = set()
    
    for tech in detected_tech:
        if tech in checked_techs:
            continue
        if tech in TECH_PATHS:
            findings = probe_tech_paths(f, domain, tech, protocol, is_client)
            for severity, path, desc in findings:
                all_findings.append((severity, f"{get_tech_display_name(tech)}: {desc} ({path})"))
            checked_techs.add(tech)
    
    return all_findings


def scan_web_vulns(f, domain: str, protocol: str = "https"):
    """Run web vulnerability scanner (nikto)."""
    write_subsection(f, "WEB VULNERABILITY SCAN (nikto)")
    log(f"Running nikto web vulnerability scan (this may take 10-20 minutes)", "SCAN")
    
    write_command_block(
        f,
        f"Nikto scan ({protocol}://{domain})",
        ["nikto", "-h", f"{protocol}://{domain}", "-Tuning", "123bde", "-timeout", "10"],
        timeout=1200,
    )


def scan_tech_fingerprint(f, domain: str, protocol: str = "https") -> Tuple[List[str], Dict[str, str]]:
    """
    Attempt to fingerprint technologies in use.
    
    Returns:
        Tuple of (detected_tech_list, headers_dict)
    """
    write_subsection(f, "TECHNOLOGY FINGERPRINTING")
    log(f"Fingerprinting technologies on {domain}", "SCAN")
    
    # Run our custom fingerprinting
    detected_tech, headers = fingerprint_technology(domain, protocol)
    
    # Also try whatweb if available for additional info
    stdout, stderr, rc = run_cmd(
        ["whatweb", "-a", "3", f"{protocol}://{domain}"],
        timeout=60
    )
    
    if rc != 127:  # Command exists
        f.write("--- External fingerprinting (whatweb) ---\n")
        f.write(f"$ whatweb -a 3 {protocol}://{domain}\n\n")
        if stdout:
            f.write(stdout)
            f.write("\n")
        if stderr and rc != 0:
            f.write(f"STDERR: {stderr}\n")
        f.write("-" * 80 + "\n\n")
    else:
        f.write("whatweb not installed - using built-in fingerprinting only\n")
        f.write("Install with: brew install whatweb (macOS) or apt install whatweb (Debian/Ubuntu)\n\n")
    
    # Display our detection results
    f.write("--- Built-in Technology Detection ---\n\n")
    
    if detected_tech:
        # Categorize technologies
        categories = categorize_tech(detected_tech)
        
        f.write(f"✓ Detected {len(detected_tech)} technologies:\n\n")
        
        # Display by category
        category_names = {
            "framework": "🖥️  Frameworks/CMS",
            "server": "⚙️  Web Servers",
            "cdn_proxy": "🌐 CDN/Proxy",
            "hosting": "☁️  Hosting Platform",
            "api": "📡 API Technologies",
        }
        
        for cat_key, cat_name in category_names.items():
            if cat_key in categories:
                f.write(f"  {cat_name}:\n")
                for tech in categories[cat_key]:
                    f.write(f"    • {get_tech_display_name(tech)}\n")
                f.write("\n")
        
        # List all detected techs
        f.write("  All detected: ")
        f.write(", ".join([get_tech_display_name(t) for t in detected_tech]))
        f.write("\n\n")
        
        # Client vs Server assessment
        if is_client_tech(detected_tech):
            f.write("  📱 Assessment: This appears to be a FRONTEND/CLIENT application\n")
            f.write("     → Server-side vulnerability checks will be adjusted accordingly\n\n")
        else:
            f.write("  🖥️  Assessment: This appears to be a BACKEND/API server\n")
            f.write("     → Full server-side security checks will be performed\n\n")
    else:
        f.write("⚠️  No specific technologies detected via fingerprinting\n")
        f.write("   This could indicate:\n")
        f.write("   - Custom/obscured technology stack\n")
        f.write("   - Well-hardened server with minimal information disclosure\n")
        f.write("   - Static site or CDN-served content\n\n")
    
    # Show relevant headers that helped with detection
    if headers:
        relevant_headers = {k: v for k, v in headers.items() 
                          if k in ['server', 'x-powered-by', 'x-aspnet-version', 
                                   'x-aspnetmvc-version', 'x-generator', 'x-drupal-cache',
                                   'x-nextjs-cache', 'x-vercel-id', 'cf-ray', 'x-amz-cf-id',
                                   'x-railway-request-id', 'x-runtime', 'x-request-id']}
        if relevant_headers:
            f.write("  Technology-revealing headers:\n")
            for k, v in relevant_headers.items():
                f.write(f"    {k}: {v}\n")
            f.write("\n")
    
    f.write("-" * 80 + "\n\n")
    
    return detected_tech, headers


# =============================================================================
# MAIN SCANNING ORCHESTRATION
# =============================================================================

def scan_domain(f, domain: str, skip_udp: bool = False, skip_nikto: bool = False) -> List[Tuple[str, str]]:
    """
    Perform comprehensive scan on a single domain.
    
    Now includes technology-aware scanning that detects the running stack
    and performs targeted security checks based on what's detected.
    
    Returns:
        List of (severity, description) tuples for all findings.
    """
    target_type = detect_target_type(domain)
    
    write_section(f, f"SCAN FOR DOMAIN: {domain}")
    f.write(f"Detected target type (from subdomain): {target_type.upper()}\n")
    f.write(f"Scan started at: {datetime.utcnow().isoformat()}Z\n\n")
    
    log(f"Starting scan for {domain} (detected type: {target_type})", "SCAN")
    
    # 1. DNS Reconnaissance
    scan_dns(f, domain)
    
    # 2. TCP Port Scanning
    open_tcp_ports = scan_ports_tcp(f, domain)
    
    # 3. UDP Port Scanning (optional, slow)
    if not skip_udp:
        scan_ports_udp(f, domain)
    else:
        f.write("\n[UDP scanning skipped per --skip-udp flag]\n\n")
    
    # 4. Determine if web ports are open
    web_ports = [p for p in open_tcp_ports if p in [80, 443, 8080, 8443, 3000, 8000]]
    has_https = 443 in open_tcp_ports or 8443 in open_tcp_ports
    has_http = 80 in open_tcp_ports or 8080 in open_tcp_ports or 8000 in open_tcp_ports or 3000 in open_tcp_ports
    
    # Use HTTPS by default if 443 is open, otherwise try HTTP
    protocol = "https" if has_https else "http"
    
    # Track all findings for summary
    all_findings = []
    tls_issues = []
    detected_tech = []
    
    # 5. TLS/SSL Analysis (if HTTPS port open)
    if has_https:
        tls_port = 443 if 443 in open_tcp_ports else 8443
        tls_issues = scan_tls(f, domain, tls_port)
        all_findings.extend([("HIGH", issue) for issue in tls_issues])
    else:
        f.write("\n[TLS scanning skipped - no HTTPS ports detected]\n\n")
    
    # 6. HTTP Headers Analysis
    header_results = {}
    if has_https or has_http:
        header_results = scan_http_headers(f, domain, protocol)
        if header_results.get("missing_security_headers"):
            all_findings.append(("MEDIUM", f"Missing {len(header_results['missing_security_headers'])} security headers"))
    
    # 7. Technology Fingerprinting - NEW: Detects running stack
    if has_https or has_http:
        detected_tech, _ = scan_tech_fingerprint(f, domain, protocol)
        log(f"Detected technologies: {', '.join([get_tech_display_name(t) for t in detected_tech]) if detected_tech else 'None'}", "INFO")
    
    # 8. Path Probing - Common sensitive paths (always run)
    sensitive_found = []
    critical_sensitive_paths = [
        '/.git/config', '/.git/HEAD', '/.env', '/.env.local', '/.env.production',
        '/config.json', '/config.yml', '/.htpasswd', '/backup.sql', '/database.sql',
        '/dump.sql', '/backup.zip'
    ]
    if has_https or has_http:
        sensitive_found = probe_paths(f, domain, SENSITIVE_PATHS, "SENSITIVE PATH ENUMERATION", protocol, fetch_accessible=True)
        for path, status in sensitive_found:
            if status == 200:
                if path in critical_sensitive_paths:
                    all_findings.append(("CRITICAL", f"Sensitive file exposed: {path}"))
                elif path in ['/robots.txt', '/sitemap.xml', '/humans.txt', '/security.txt', '/.well-known/security.txt']:
                    # These are generally OK
                    pass
                else:
                    all_findings.append(("MEDIUM", f"Potentially sensitive path accessible: {path}"))
    
    # 9. TECHNOLOGY-SPECIFIC CHECKS - NEW: Runs checks based on detected stack
    is_frontend_app = is_client_tech(detected_tech) or target_type == 'client'
    
    if has_https or has_http:
        if detected_tech:
            write_section(f, "TECHNOLOGY-SPECIFIC SECURITY CHECKS")
            f.write(f"Running specialized checks for detected technologies...\n")
            f.write(f"Detected stack: {', '.join([get_tech_display_name(t) for t in detected_tech])}\n")
            f.write(f"Application type: {'Frontend/Client' if is_frontend_app else 'Backend/API/Server'}\n\n")
            
            # Run technology-specific checks
            tech_findings = run_all_tech_checks(f, domain, detected_tech, protocol, target_type)
            all_findings.extend(tech_findings)
        else:
            # No specific tech detected - run generic checks
            write_section(f, "GENERIC SECURITY CHECKS")
            f.write("No specific technology detected - running generic security checks...\n\n")
            
            # Run common framework checks anyway (FastAPI, Spring, etc.)
            generic_techs_to_check = ['fastapi', 'spring', 'django', 'laravel', 'rails', 'wordpress']
            for tech in generic_techs_to_check:
                if tech in TECH_PATHS:
                    findings = probe_tech_paths(f, domain, tech, protocol, is_frontend_app)
                    for severity, path, desc in findings:
                        all_findings.append((severity, f"{get_tech_display_name(tech)}: {desc} ({path})"))
        
        # Always run these generic security checks regardless of detected tech
        write_section(f, "GENERIC INFRASTRUCTURE SECURITY CHECKS")
        f.write("Running infrastructure-level security checks...\n\n")
        
        generic_security_checks = [
            'database',       # Database admin panels
            'devops',         # CI/CD and DevOps configs
            'monitoring',     # Monitoring dashboards
            'queues',         # Message queue UIs
            'source_control', # Git/SVN exposure
            'backups',        # Backup files
            'admin_panels',   # Generic admin panels
            'credentials',    # Secrets and credentials
        ]
        
        for tech in generic_security_checks:
            if tech in TECH_PATHS:
                findings = probe_tech_paths(f, domain, tech, protocol, is_frontend_app)
                for severity, path, desc in findings:
                    all_findings.append((severity, f"{desc} ({path})"))
    
    # 10. API endpoint enumeration (for API/unknown types)
    api_found = []
    if target_type in ['api', 'unknown'] and not is_frontend_app and (has_https or has_http):
        api_found = probe_paths(f, domain, API_PATHS, "API ENDPOINT ENUMERATION", protocol, fetch_accessible=True)
        for path, status in api_found:
            if status == 200:
                if path in ['/metrics', '/debug']:
                    all_findings.append(("HIGH", f"Sensitive endpoint exposed: {path}"))
                elif path == '/graphql':
                    all_findings.append(("MEDIUM", f"GraphQL endpoint found at {path}"))
    
    # 11. Auth-specific checks (for auth types)
    auth_found = []
    if target_type in ['auth', 'unknown'] and (has_https or has_http):
        auth_found = probe_paths(f, domain, AUTH_PATHS, "AUTH/OAUTH ENDPOINT ENUMERATION", protocol, fetch_accessible=True)
        # OIDC discovery endpoints are expected, not a vulnerability
        for path, status in auth_found:
            if status == 200 and path in ['/.well-known/openid-configuration', '/.well-known/jwks.json']:
                f.write(f"  ℹ️  Standard OIDC discovery endpoint found (expected)\n")
    
    # 12. Web vulnerability scan (nikto)
    if not skip_nikto and (has_https or has_http):
        scan_web_vulns(f, domain, protocol)
    elif skip_nikto:
        f.write("\n[Nikto scan skipped per --skip-nikto flag]\n\n")
    
    # =========================================================================
    # SCAN SUMMARY
    # =========================================================================
    write_section(f, "SCAN SUMMARY")
    
    f.write(f"Domain: {domain}\n")
    f.write(f"Target type (subdomain-based): {target_type.upper()}\n")
    f.write(f"Open TCP ports: {', '.join(map(str, open_tcp_ports)) if open_tcp_ports else 'None detected'}\n")
    f.write(f"Web service: {'Yes' if (has_https or has_http) else 'No'}\n")
    f.write(f"HTTPS: {'Yes' if has_https else 'No'}\n\n")
    
    # Technology summary
    f.write("--- DETECTED TECHNOLOGY STACK ---\n")
    if detected_tech:
        categories = categorize_tech(detected_tech)
        for cat, techs in categories.items():
            f.write(f"  {cat.title()}: {', '.join([get_tech_display_name(t) for t in techs])}\n")
        f.write(f"\n  Application assessment: {'Frontend/Client' if is_frontend_app else 'Backend/API/Server'}\n")
    else:
        f.write("  No specific technologies detected\n")
    f.write("\n")
    
    f.write(f"Scan completed at: {datetime.utcnow().isoformat()}Z\n\n")
    
    # Findings summary
    if all_findings:
        f.write("=" * 60 + "\n")
        f.write("🎯 FINDINGS SUMMARY\n")
        f.write("=" * 60 + "\n\n")
        
        # Sort by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sorted_findings = sorted(all_findings, key=lambda x: severity_order.get(x[0], 5))
        
        # Remove duplicates while preserving order
        seen = set()
        unique_findings = []
        for finding in sorted_findings:
            if finding not in seen:
                seen.add(finding)
                unique_findings.append(finding)
        
        critical_count = sum(1 for s, _ in unique_findings if s == "CRITICAL")
        high_count = sum(1 for s, _ in unique_findings if s == "HIGH")
        medium_count = sum(1 for s, _ in unique_findings if s == "MEDIUM")
        low_count = sum(1 for s, _ in unique_findings if s == "LOW")
        
        f.write(f"Total unique findings: {len(unique_findings)}\n")
        f.write(f"  🔴 CRITICAL: {critical_count}\n")
        f.write(f"  🟠 HIGH: {high_count}\n")
        f.write(f"  🟡 MEDIUM: {medium_count}\n")
        if low_count > 0:
            f.write(f"  🔵 LOW: {low_count}\n")
        f.write("\n")
        
        # Group by severity for readability
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            sev_findings = [f for s, f in unique_findings if s == sev]
            if sev_findings:
                icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}.get(sev, "•")
                f.write(f"{icon} {sev} ({len(sev_findings)}):\n")
                for desc in sev_findings:
                    f.write(f"    • {desc}\n")
                f.write("\n")
        
        # Recommendations section
        if critical_count > 0 or high_count > 0:
            f.write("=" * 60 + "\n")
            f.write("📋 PRIORITY RECOMMENDATIONS\n")
            f.write("=" * 60 + "\n\n")
            
            if critical_count > 0:
                f.write("🔴 CRITICAL ISSUES - Immediate action required:\n")
                for severity, desc in unique_findings:
                    if severity == "CRITICAL":
                        f.write(f"   • {desc}\n")
                f.write("\n")
            
            if high_count > 0:
                f.write("🟠 HIGH ISSUES - Address within 24-48 hours:\n")
                for severity, desc in unique_findings:
                    if severity == "HIGH":
                        f.write(f"   • {desc}\n")
                f.write("\n")
        
        log(f"Found {critical_count} critical, {high_count} high, {medium_count} medium issues", 
            "WARN" if critical_count > 0 else "INFO")
    else:
        f.write("✅ No significant security findings detected.\n\n")
        f.write("This could indicate:\n")
        f.write("  • Well-configured and hardened application\n")
        f.write("  • Limited attack surface exposed\n")
        f.write("  • Consider running deeper internal tests\n\n")
    
    log(f"Completed scan for {domain}", "DONE")
    
    return all_findings


def write_report_header(f, domain: str, skip_udp: bool, skip_nikto: bool):
    """Write the report header."""
    f.write("=" * 80 + "\n")
    f.write("EXTERNAL PENETRATION TEST REPORT\n")
    f.write("Technology-Aware Security Scanner\n")
    f.write("=" * 80 + "\n\n")
    f.write(f"Generated at (UTC): {datetime.utcnow().isoformat()}Z\n")
    f.write(f"Target: {domain}\n")
    f.write(f"Options: UDP={'enabled' if not skip_udp else 'disabled'}, ")
    f.write(f"Nikto={'enabled' if not skip_nikto else 'disabled'}\n")
    f.write("\n")
    
    f.write("SCANNER CAPABILITIES:\n")
    f.write("  • Technology fingerprinting (30+ frameworks/servers)\n")
    f.write("  • Intelligent check selection based on detected stack\n")
    f.write("  • Client vs. Server app detection\n")
    f.write("  • 400+ technology-specific security paths checked\n")
    f.write("\n")
    
    f.write("SUPPORTED TECHNOLOGIES:\n")
    f.write("  Python:     FastAPI, Flask, Django\n")
    f.write("  JavaScript: Express.js, Next.js, Nuxt.js, NestJS\n")
    f.write("  PHP:        Laravel, Symfony, WordPress, Drupal, Joomla\n")
    f.write("  Ruby:       Ruby on Rails\n")
    f.write("  Java:       Spring Boot, Apache Tomcat, Jetty\n")
    f.write("  Go:         Gin, standard Go servers\n")
    f.write("  .NET:       ASP.NET, ASP.NET Core\n")
    f.write("  Servers:    Nginx, Apache, IIS\n")
    f.write("  CDN/Proxy:  Cloudflare, CloudFront, Vercel, Netlify\n")
    f.write("  Hosting:    Railway, Heroku, AWS\n")
    f.write("  API:        GraphQL, Swagger/OpenAPI\n")
    f.write("\n")
    
    f.write("TOOLS USED:\n")
    f.write("  - nmap (port scanning, service detection, TLS analysis)\n")
    f.write("  - curl (HTTP requests, header analysis, path probing)\n")
    f.write("  - dig (DNS enumeration)\n")
    f.write("  - whois (domain information)\n")
    f.write("  - openssl (TLS certificate analysis)\n")
    f.write("  - nikto (web vulnerability scanning)\n")
    f.write("  - whatweb (technology fingerprinting, if available)\n")
    f.write("  - Built-in fingerprinting engine (headers, body, path probing)\n")
    f.write("\n" + "=" * 80 + "\n")


def write_report_footer(f):
    """Write the report footer."""
    f.write("\n" + "=" * 80 + "\n")
    f.write("END OF REPORT\n")
    f.write(f"Completed at (UTC): {datetime.utcnow().isoformat()}Z\n")
    f.write("=" * 80 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Comprehensive external penetration testing scanner for web applications.",
        epilog="Example: python scan.py flowmyna.dev"
    )
    parser.add_argument(
        "domain",
        help="Domain to scan (e.g., flowmyna.dev)",
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Output directory for report (default: current directory)",
    )
    parser.add_argument(
        "--skip-udp",
        action="store_true",
        help="Skip UDP port scanning (faster but less thorough)",
    )
    parser.add_argument(
        "--skip-nikto",
        action="store_true",
        help="Skip nikto web vulnerability scan (faster)",
    )
    parser.add_argument(
        "--skip-dns",
        action="store_true",
        help="Skip DNS reconnaissance",
    )

    args = parser.parse_args()

    # Validate and clean domain
    domain = clean_domain(args.domain)
    if not validate_domain(domain):
        log(f"Invalid domain format: {args.domain}", "ERROR")
        sys.exit(1)
    
    # Generate timestamp and filename
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    safe_domain = domain.replace(".", "_").replace("/", "_")
    
    # Determine output directory
    output_dir = args.output if args.output else "."
    if args.output and not os.path.exists(args.output):
        os.makedirs(args.output)
    
    report_path = os.path.join(output_dir, f"{safe_domain}_scan_{ts}.txt")

    log(f"Starting external penetration test", "INFO")
    log(f"Target: {domain}", "INFO")
    log(f"Report will be saved to: {report_path}", "INFO")
    print()

    with open(report_path, "w", encoding="utf-8") as f:
        write_report_header(f, domain, args.skip_udp, args.skip_nikto)
        
        findings = scan_domain(
            f, 
            domain, 
            skip_udp=args.skip_udp,
            skip_nikto=args.skip_nikto
        )
        
        write_report_footer(f)

    # Print final summary
    print()
    print("=" * 60)
    print(f"SCAN COMPLETE: {domain}")
    print("=" * 60)
    
    if findings:
        critical = sum(1 for s, _ in findings if s == "CRITICAL")
        high = sum(1 for s, _ in findings if s == "HIGH")
        medium = sum(1 for s, _ in findings if s == "MEDIUM")
        
        print(f"\nFindings:")
        if critical > 0:
            print(f"  🔴 {critical} CRITICAL")
        if high > 0:
            print(f"  🟠 {high} HIGH")
        if medium > 0:
            print(f"  🟡 {medium} MEDIUM")
        
        if critical == 0 and high == 0 and medium == 0:
            print(f"  ✅ No significant issues found")
        
        print(f"\nDetails:")
        for severity, description in findings:
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(severity, "•")
            print(f"  {icon} {description}")
    else:
        print(f"\n  ✅ No significant issues found")
    
    print(f"\n{'=' * 60}")
    print(f"Report saved: {report_path}")
    print(f"To view: less {report_path}")


if __name__ == "__main__":
    main()
