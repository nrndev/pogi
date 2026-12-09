package generic

// The Elastic Beanstalk platform catalog: every platform branch AWS lists, one per line
// as platform|branch|order|lifecycle|tiers (W = web server only, WW = web server and
// worker, - = none). Platform versions and solution stacks are made from the Amazon
// Linux 2023 and Windows Server rows.
const ebBranchData = `.NET Core on Linux|.NET 10 running on 64bit Amazon Linux 2023|11300|Supported|WW
.NET Core on Linux|.NET 9 running on 64bit Amazon Linux 2023|11200|Supported|WW
.NET Core on Linux|.NET 8 running on 64bit Amazon Linux 2023|11100|Supported|WW
.NET Core on Linux|.NET 6 running on 64bit Amazon Linux 2023|11000|Retired|WW
.NET Core on Linux|.NET Core running on 64bit Amazon Linux 2|11000|Retired|WW
.NET on Windows Server|IIS 10.0 running on 64bit Windows Server 2025|10500|Supported|W
.NET on Windows Server|IIS 10.0 running on 64bit Windows Server Core 2025|10400|Supported|W
.NET on Windows Server|IIS 10.0 running on 64bit Windows Server 2022|10200|Supported|W
.NET on Windows Server|IIS 10.0 running on 64bit Windows Server Core 2022|10100|Supported|W
.NET on Windows Server|IIS 10.0 running on 64bit Windows Server 2019|10000|Supported|W
.NET on Windows Server|IIS 10.0 running on 64bit Windows Server Core 2019|9900|Supported|W
.NET on Windows Server|IIS 10.0 running on 64bit Windows Server 2016|9800|Deprecated|W
.NET on Windows Server|IIS 10.0 running on 64bit Windows Server Core 2016|9700|Deprecated|W
.NET on Windows Server|IIS 8.5 running on 64bit Windows Server 2012 R2|9600|Retired|W
.NET on Windows Server|IIS 8.5 running on 64bit Windows Server Core 2012 R2|9500|Retired|W
.NET on Windows Server|IIS 8 running on 64bit Windows Server 2012|9400|Retired|W
.NET on Windows Server|IIS 7.5 running on 64bit Windows Server 2008 R2|9300|Retired|W
Docker|Docker running on 64bit Amazon Linux 2023|12000|Supported|WW
Docker|ECS running on 64bit Amazon Linux 2023|11500|Supported|WW
Docker|(BETA) Docker running on 64bit Amazon Linux 2|11000|Retired|WW
Docker|Docker running on 64bit Amazon Linux 2|11000|Retired|WW
Docker|ECS running on 64bit Amazon Linux 2|10500|Retired|WW
Docker|Multi-container Docker running on 64bit Amazon Linux|10000|Retired|WW
Docker|Docker running on 64bit Amazon Linux|9000|Retired|WW
GlassFish|Preconfigured Docker - GlassFish 5.0 with Java 8 running on 64bit Amazon Linux|10000|Retired|WW
GlassFish|Preconfigured Docker - GlassFish 4.1 with Java 8 running on 64bit Amazon Linux|9900|Retired|WW
GlassFish|Preconfigured Docker - GlassFish 4.1 with Java 8 running on 64bit Debian|9800|Retired|WW
GlassFish|Preconfigured Docker - GlassFish 4.0 with Java 7 running on 64bit Debian|9700|Retired|WW
Go|Go 1 running on 64bit Amazon Linux 2023|12000|Supported|WW
Go|(BETA) Go 1 running on 64bit Amazon Linux 2|11000|Retired|WW
Go|Go 1 running on 64bit Amazon Linux 2|11000|Retired|WW
Go|Go 1 running on 64bit Amazon Linux|10000|Retired|WW
Go|Preconfigured Docker - Go 1.4 running on 64bit Debian|9900|Retired|WW
Go|Preconfigured Docker - Go 1.3 running on 64bit Debian|9800|Retired|WW
Java|Corretto 25 running on 64bit Amazon Linux 2023|11400|Supported|WW
Java|Corretto 21 running on 64bit Amazon Linux 2023|11300|Supported|WW
Java|Corretto 17 running on 64bit Amazon Linux 2023|11200|Supported|WW
Java|Corretto 11 running on 64bit Amazon Linux 2023|11100|Supported|WW
Java|Corretto 8 running on 64bit Amazon Linux 2023|11000|Supported|WW
Java|Corretto 17 running on 64bit Amazon Linux 2|10100|Retired|WW
Java|(BETA) Corretto 11 running on 64bit Amazon Linux 2|10000|Retired|WW
Java|Corretto 11 running on 64bit Amazon Linux 2|10000|Retired|WW
Java|(BETA) Corretto 8 running on 64bit Amazon Linux 2|9900|Retired|WW
Java|Corretto 8 running on 64bit Amazon Linux 2|9900|Retired|WW
Java|Java 8 running on 64bit Amazon Linux|8900|Retired|WW
Java|Java 7 running on 64bit Amazon Linux|8800|Retired|WW
Node.js|Node.js 24 running on 64bit Amazon Linux 2023|12300|Supported|WW
Node.js|Node.js 22 running on 64bit Amazon Linux 2023|12200|Supported|WW
Node.js|Node.js 20 running on 64bit Amazon Linux 2023|12100|Retired|WW
Node.js|Node.js 18 running on 64bit Amazon Linux 2023|12000|Retired|WW
Node.js|Node.js 18 running on 64bit Amazon Linux 2|11400|Retired|WW
Node.js|Node.js 16 running on 64bit Amazon Linux 2|11300|Retired|WW
Node.js|Node.js 14 running on 64bit Amazon Linux 2|11200|Retired|WW
Node.js|(BETA) Node.js 12 running on 64bit Amazon Linux 2|11100|Retired|WW
Node.js|Node.js 10 running on 64bit Amazon Linux 2|11100|Retired|WW
Node.js|Node.js 12 running on 64bit Amazon Linux 2|11100|Retired|WW
Node.js|(BETA) Node.js 10 running on 64bit Amazon Linux 2|11000|Retired|WW
Node.js|Node.js running on 64bit Amazon Linux|10000|Retired|WW
Node.js|Node.js running on 32bit Amazon Linux|9900|Retired|WW
PHP|PHP 8.5 running on 64bit Amazon Linux 2023|12400|Supported|WW
PHP|PHP 8.4 running on 64bit Amazon Linux 2023|12300|Supported|WW
PHP|PHP 8.3 running on 64bit Amazon Linux 2023|12200|Supported|WW
PHP|PHP 8.2 running on 64bit Amazon Linux 2023|12100|Supported|WW
PHP|PHP 8.1 running on 64bit Amazon Linux 2023|12000|Retired|WW
PHP|PHP 8.1 running on 64bit Amazon Linux 2|11400|Retired|WW
PHP|PHP 8.0 running on 64bit Amazon Linux 2|11300|Retired|WW
PHP|(BETA) PHP 7.4 running on 64bit Amazon Linux 2|11200|Retired|WW
PHP|PHP 7.4 running on 64bit Amazon Linux 2|11200|Retired|WW
PHP|(BETA) PHP 7.3 running on 64bit Amazon Linux 2|11100|Retired|WW
PHP|PHP 7.3 running on 64bit Amazon Linux 2|11100|Retired|WW
PHP|(BETA) PHP 7.2 running on 64bit Amazon Linux 2|11000|Retired|WW
PHP|PHP 7.2 running on 64bit Amazon Linux 2|11000|Retired|WW
PHP|PHP 7.3 running on 64bit Amazon Linux|10000|Retired|WW
PHP|PHP 7.2 running on 64bit Amazon Linux|9900|Retired|WW
PHP|PHP 7.1 running on 64bit Amazon Linux|9800|Retired|WW
PHP|PHP 7.0 running on 64bit Amazon Linux|9700|Retired|WW
PHP|PHP 5.6 running on 64bit Amazon Linux|9600|Retired|WW
PHP|PHP 5.5 running on 64bit Amazon Linux|9500|Retired|WW
PHP|PHP 5.4 running on 64bit Amazon Linux|9400|Retired|WW
PHP|PHP 5.5 running on 32bit Amazon Linux|9300|Retired|WW
PHP|PHP 5.4 running on 32bit Amazon Linux|9200|Retired|WW
PHP|PHP 5.3 running on 64bit Amazon Linux|9100|Retired|WW
PHP|PHP 5.3 running on 32bit Amazon Linux|9000|Retired|WW
PHP|Legacy - PHP 5.3 running on 64bit Amazon Linux|8900|Retired|W
PHP|Legacy - PHP 5.3 running on 32bit Amazon Linux|8800|Retired|W
Packer|Elastic Beanstalk Packer Builder|10000|Supported|-
Python|Python 3.14 running on 64bit Amazon Linux 2023|13500|Supported|WW
Python|Python 3.13 running on 64bit Amazon Linux 2023|13400|Supported|WW
Python|Python 3.12 running on 64bit Amazon Linux 2023|13300|Supported|WW
Python|Python 3.11 running on 64bit Amazon Linux 2023|13200|Supported|WW
Python|Python 3.9 running on 64bit Amazon Linux 2023|13000|Retired|WW
Python|Python 3.8 running on 64bit Amazon Linux 2|12000|Retired|WW
Python|(BETA) Python 3.7 running on 64bit Amazon Linux 2|11000|Retired|WW
Python|Python 3.7 running on 64bit Amazon Linux 2|11000|Retired|WW
Python|Python 3.6 running on 64bit Amazon Linux|10000|Retired|WW
Python|Python 3.4 running on 64bit Amazon Linux|9900|Retired|WW
Python|Python 2.7 running on 64bit Amazon Linux|9800|Retired|WW
Python|Python 2.6 running on 64bit Amazon Linux|9700|Retired|WW
Python|Python 2.7 running on 32bit Amazon Linux|9600|Retired|WW
Python|Python 2.6 running on 32bit Amazon Linux|9500|Retired|WW
Python|Preconfigured Docker - Python 3.4 running on 64bit Debian|8500|Retired|WW
Python|Preconfigured Docker - Python 3.4 running on 64bit Amazon Linux|8400|Retired|WW
Ruby|Ruby 4.0 running on 64bit Amazon Linux 2023|12400|Supported|WW
Ruby|Ruby 3.4 running on 64bit Amazon Linux 2023|12300|Supported|WW
Ruby|Ruby 3.3 running on 64bit Amazon Linux 2023|12200|Supported|WW
Ruby|Ruby 3.2 running on 64bit Amazon Linux 2023|12100|Retired|WW
Ruby|Ruby 3.0 running on 64bit Amazon Linux 2|11300|Retired|WW
Ruby|(BETA) Ruby 2.7 running on 64bit Amazon Linux 2|11200|Retired|WW
Ruby|Ruby 2.7 running on 64bit Amazon Linux 2|11200|Retired|WW
Ruby|(BETA) Ruby 2.6 running on 64bit Amazon Linux 2|11100|Retired|WW
Ruby|Ruby 2.6 running on 64bit Amazon Linux 2|11100|Retired|WW
Ruby|(BETA) Ruby 2.5 running on 64bit Amazon Linux 2|11000|Retired|WW
Ruby|Ruby 2.5 running on 64bit Amazon Linux 2|11000|Retired|WW
Ruby|Puma with Ruby 2.6 running on 64bit Amazon Linux|10000|Retired|WW
Ruby|Puma with Ruby 2.5 running on 64bit Amazon Linux|9900|Retired|WW
Ruby|Puma with Ruby 2.4 running on 64bit Amazon Linux|9800|Retired|WW
Ruby|Puma with Ruby 2.3 running on 64bit Amazon Linux|9700|Retired|WW
Ruby|Puma with Ruby 2.2 running on 64bit Amazon Linux|9600|Retired|WW
Ruby|Puma with Ruby 2.1 running on 64bit Amazon Linux|9500|Retired|WW
Ruby|Puma with Ruby 2.0 running on 64bit Amazon Linux|9400|Retired|WW
Ruby|Passenger with Ruby 2.6 running on 64bit Amazon Linux|8400|Retired|WW
Ruby|Passenger with Ruby 2.5 running on 64bit Amazon Linux|8300|Retired|WW
Ruby|Passenger with Ruby 2.4 running on 64bit Amazon Linux|8200|Retired|WW
Ruby|Passenger with Ruby 2.3 running on 64bit Amazon Linux|8100|Retired|WW
Ruby|Passenger with Ruby 2.2 running on 64bit Amazon Linux|8000|Retired|WW
Ruby|Passenger with Ruby 2.1 running on 64bit Amazon Linux|7900|Retired|WW
Ruby|Passenger with Ruby 2.0 running on 64bit Amazon Linux|7800|Retired|WW
Ruby|Passenger with Ruby 1.9.3 running on 64bit Amazon Linux|7700|Retired|WW
Ruby|Passenger with Ruby 1.9.3 running on 32bit Amazon Linux|7600|Retired|WW
Ruby|Passenger with Ruby 1.8.7 running on 64bit Amazon Linux|7500|Retired|WW
Ruby|Passenger with Ruby 1.8.7 running on 32bit Amazon Linux|7400|Retired|WW
Tomcat|Tomcat 11 with Corretto 25 running on 64bit Amazon Linux 2023|12800|Supported|WW
Tomcat|Tomcat 11 with Corretto 21 running on 64bit Amazon Linux 2023|12700|Supported|WW
Tomcat|Tomcat 11 with Corretto 17 running on 64bit Amazon Linux 2023|12600|Supported|WW
Tomcat|Tomcat 10 with Corretto 21 running on 64bit Amazon Linux 2023|12500|Supported|WW
Tomcat|Tomcat 10 with Corretto 17 running on 64bit Amazon Linux 2023|12400|Supported|WW
Tomcat|Tomcat 9 with Corretto 17 running on 64bit Amazon Linux 2023|12200|Supported|WW
Tomcat|Tomcat 9 with Corretto 11 running on 64bit Amazon Linux 2023|12100|Supported|WW
Tomcat|Tomcat 9 with Corretto 8 running on 64bit Amazon Linux 2023|12000|Supported|WW
Tomcat|Tomcat 9 with Corretto 11 running on 64bit Amazon Linux 2|11500|Retired|WW
Tomcat|Tomcat 9 with Corretto 8 running on 64bit Amazon Linux 2|11400|Retired|WW
Tomcat|Tomcat 8.5 with Corretto 11 running on 64bit Amazon Linux 2|11300|Retired|WW
Tomcat|Tomcat 8.5 with Corretto 8 running on 64bit Amazon Linux 2|11200|Retired|WW
Tomcat|Tomcat 7 with Corretto 11 running on 64bit Amazon Linux 2|11100|Retired|WW
Tomcat|Tomcat 7 with Corretto 8 running on 64bit Amazon Linux 2|11000|Retired|WW
Tomcat|Tomcat 8.5 with Java 8 running on 64bit Amazon Linux|10000|Retired|WW
Tomcat|Tomcat 8 with Java 8 running on 64bit Amazon Linux|9900|Retired|WW
Tomcat|Tomcat 7 with Java 7 running on 64bit Amazon Linux|9800|Retired|WW
Tomcat|Tomcat 7 with Java 6 running on 64bit Amazon Linux|9700|Retired|WW
Tomcat|Tomcat 7 with Java 7 running on 32bit Amazon Linux|9600|Retired|WW
Tomcat|Tomcat 7 with Java 6 running on 32bit Amazon Linux|9500|Retired|WW
Tomcat|Tomcat 6 with Java 6 running on 64bit Amazon Linux|9400|Retired|WW
Tomcat|Tomcat 6 with Java 6 running on 32bit Amazon Linux|9300|Retired|WW
Tomcat|Legacy - Tomcat 7 with Java 6 running on 64bit Amazon Linux|9200|Retired|W
Tomcat|Legacy - Tomcat 7 with Java 6 running on 32bit Amazon Linux|9100|Retired|W
Tomcat|Legacy - Tomcat 6 with Java 6 running on 64bit Amazon Linux|9000|Retired|W
Tomcat|Legacy - Tomcat 6 with Java 6 running on 32bit Amazon Linux|8900|Retired|W
Windows|Legacy - IIS 7.5 running on 64bit Windows Server|9700|Retired|W
Windows|Legacy - IIS 8 running on 64bit Windows Server|9700|Retired|W`
