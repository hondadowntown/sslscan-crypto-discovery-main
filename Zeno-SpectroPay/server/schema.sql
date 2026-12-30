-- ZENO tables. Model documents are stored as LONGTEXT, not JSON: MySQL's JSON type
-- reorders object keys, which would change exports and saved snapshots.
CREATE TABLE IF NOT EXISTS sp_model (
  id INT PRIMARY KEY,
  revision INT NOT NULL,
  body LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS sp_history (
  id INT AUTO_INCREMENT PRIMARY KEY,
  revision INT NOT NULL,
  date VARCHAR(40) NOT NULL,
  summary TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS sp_files (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  mime VARCHAR(100) NOT NULL,
  body LONGBLOB NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS sp_snapshots (
  revision INT PRIMARY KEY,
  stamp VARCHAR(40) NOT NULL,
  session TEXT NOT NULL,
  summary TEXT NOT NULL,
  changes LONGTEXT NOT NULL,
  body LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS sp_archnizant_versions (
  revision INT PRIMARY KEY,
  date VARCHAR(40) NOT NULL,
  rationale TEXT NOT NULL,
  body LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
