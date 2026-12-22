package setup

import (
	"github.com/govwa/util/database"
	"github.com/govwa/util/password"
)

const (
	DropUsersTable = `DROP TABLE IF EXISTS Users`

	CreateUsersTable = `CREATE TABLE Users (
		id int(10) NOT NULL AUTO_INCREMENT,
		uname varchar(100) NOT NULL,
		pass varchar(100) NOT NULL,
		PRIMARY KEY (id)
	  ) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=latin1`

	InsertUsers = `INSERT INTO Users (id, uname, pass) VALUES (1,'admin',?),(2,'user1',?)`

	DropProfilesTable = `DROP TABLE IF EXISTS Profile`

	CreateProfilesTable = `CREATE TABLE Profile (
		profile_id int(10) NOT NULL AUTO_INCREMENT,
		user_id int(10) NOT NULL,
		full_name varchar(100) NOT NULL,
		city varchar(100) NOT NULL,
		phone_number varchar(15) NOT NULL,
		PRIMARY KEY (profile_id)
	  ) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=latin1`

	InsertProfile = `INSERT INTO Profile VALUES (1,1,'Andro','Jakarta','08882112345'),(2,2,'Rocky','Bandung','08882112345')`
)

/* default accounts, stored as bcrypt hashes */
var defaultPasswords = []string{"govwaadmin", "govwauser1"}

func createUsersTable() error {
	db, err := database.Connect()
	if err != nil {
		return err
	}

	hashes := make([]interface{}, 0, len(defaultPasswords))
	for _, plain := range defaultPasswords {
		h, err := password.Hash(plain)
		if err != nil {
			return err
		}
		hashes = append(hashes, h)
	}

	if _, err = db.Exec(DropUsersTable); err != nil {
		return err
	}
	if _, err = db.Exec(CreateUsersTable); err != nil {
		return err
	}
	if _, err = db.Exec(InsertUsers, hashes...); err != nil {
		return err
	}
	return nil
}

func createProfileTable() error {
	db, err := database.Connect()
	if err != nil {
		return err
	}
	if _, err = db.Exec(DropProfilesTable); err != nil {
		return err
	}
	if _, err = db.Exec(CreateProfilesTable); err != nil {
		return err
	}
	if _, err = db.Exec(InsertProfile); err != nil {
		return err
	}
	return nil
}
