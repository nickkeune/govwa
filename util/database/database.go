package database

import (
	"database/sql"
	"fmt"
	"log"
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/govwa/util/config"
)

const (
	maxOpenConns    = 10
	maxIdleConns    = 5
	connMaxLifetime = 5 * time.Minute
)

var (
	mu   sync.Mutex
	pool *sql.DB
)

// Connect returns the application-wide connection pool, opening it on first
// use. The pool is shared, so callers must not Close it.
func Connect() (*sql.DB, error) {
	mu.Lock()
	defer mu.Unlock()

	if pool != nil {
		return pool, nil
	}

	db, err := open(config.Cfg)
	if err != nil {
		return nil, err
	}
	pool = db
	return pool, nil
}

func open(cfg *config.Config) (*sql.DB, error) {
	if err := createDatabase(cfg); err != nil {
		return nil, err
	}

	dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/%s", cfg.User, cfg.Password, cfg.Sqlhost, cfg.Sqlport, cfg.Dbname)
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(maxOpenConns)
	db.SetMaxIdleConns(maxIdleConns)
	db.SetConnMaxLifetime(connMaxLifetime)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func createDatabase(cfg *config.Config) error {
	dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/", cfg.User, cfg.Password, cfg.Sqlhost, cfg.Sqlport)
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	_, err = db.Exec("CREATE DATABASE IF NOT EXISTS `" + cfg.Dbname + "`")
	return err
}

func CheckDatabase() (bool, error) {

	/* this function use to check if no database selected and will redirect to setup page */

	db, err := Connect()
	if err != nil {
		log.Printf("Connection Error %s ", err.Error())
		return false, err
	}

	const (
		checksql = `SELECT 1  FROM Users limit 1` //this will check if Table dbname.Users exist otherways will redirect to setup page
	)
	if _, err = db.Exec(checksql); err != nil {
		log.Println(err.Error())
		return false, err
	}
	return true, nil
}
