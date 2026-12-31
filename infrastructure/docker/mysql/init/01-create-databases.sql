CREATE DATABASE IF NOT EXISTS identity_db;
CREATE DATABASE IF NOT EXISTS portfolio_db;
CREATE DATABASE IF NOT EXISTS market_data_db;
CREATE DATABASE IF NOT EXISTS analytics_db;
CREATE DATABASE IF NOT EXISTS notification_db;
CREATE DATABASE IF NOT EXISTS user_db;

GRANT ALL PRIVILEGES ON identity_db.* TO 'stock_user'@'%';
GRANT ALL PRIVILEGES ON portfolio_db.* TO 'stock_user'@'%';
GRANT ALL PRIVILEGES ON market_data_db.* TO 'stock_user'@'%';
GRANT ALL PRIVILEGES ON analytics_db.* TO 'stock_user'@'%';
GRANT ALL PRIVILEGES ON notification_db.* TO 'stock_user'@'%';
GRANT ALL PRIVILEGES ON user_db.* TO 'stock_user'@'%';

FLUSH PRIVILEGES;