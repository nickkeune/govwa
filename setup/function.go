package setup

import (
	"database/sql"

	"github.com/govwa/util/database"
)

const (
	DropUsersTable = `DROP TABLE Users`

	CreateUsersTable = `CREATE TABLE Users (
		id int(10) NOT NULL AUTO_INCREMENT,
		uname varchar(100) NOT NULL,
		pass varchar(100) NOT NULL,
		PRIMARY KEY (id)
	  ) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=latin1`

	InsertUsers = `INSERT INTO Users VALUES (1,'admin','9f3b6fa4703a5ba96fda0dee48ec76fc'),(2,'user1','ff1d5c0015a535b01a5d03a373bf06f6')`

	CreateProfilesTable = `CREATE TABLE IF NOT EXISTS Profile (
		profile_id int(10) NOT NULL AUTO_INCREMENT,
		user_id int(10) NOT NULL,
		full_name varchar(100) NOT NULL,
		city varchar(100) NOT NULL,
		phone_number varchar(15) NOT NULL,
		PRIMARY KEY (profile_id)
	  ) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=latin1`

	InsertProfile = `INSERT IGNORE INTO Profile VALUES (1,1,'Andro','Jakarta','08882112345'),(2,2,'Rocky','Bandung','08882112345')`
)

var DB *sql.DB
var err error

/*func init() {
	DB, err = database.Connect()
	if err != nil {
		log.Println(err.Error())
	}
}*/

const checkUsersTable = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'Users'`

func isInstalled() (bool, error) {
	db, err := database.Connect()
	if err != nil {
		return false, err
	}
	defer db.Close()

	var cnt int
	if err := db.QueryRow(checkUsersTable).Scan(&cnt); err != nil {
		return false, err
	}
	return cnt > 0, nil
}

/* CREATE TABLE fails if Users already exists, so a concurrent setup request cannot reset an installed database */
func createUsersTable() error {
	if _, err := DB.Exec(CreateUsersTable); err != nil {
		return err
	}
	if _, err := DB.Exec(InsertUsers); err != nil {
		DB.Exec(DropUsersTable)
		return err
	}
	return nil
}

func createProfileTable() error {
	if _, err := DB.Exec(CreateProfilesTable); err != nil {
		return err
	}
	if _, err := DB.Exec(InsertProfile); err != nil {
		return err
	}
	return nil
}
