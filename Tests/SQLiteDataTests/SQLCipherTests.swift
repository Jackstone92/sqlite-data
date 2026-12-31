#if canImport(GRDBSQLCipher)
  import Foundation
  import GRDB
  import SQLiteData
  import Testing

  struct SQLCipherTests {
    @Table("cipherEntries") struct Entry {
      let id: Int
      var value: String
    }

    @Test func reopensEncryptedDatabase() throws {
      let directory = URL.temporaryDirectory.appending(path: UUID().uuidString)
      try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: directory) }
      let path = directory.appending(path: "entries.sqlite").path
      let passphrase = "test passphrase"
      var configuration = Configuration()
      configuration.prepareDatabase { db in
        try db.usePassphrase(passphrase)
      }

      do {
        let database = try DatabasePool(path: path, configuration: configuration)
        try database.write { db in
          let cipherVersion = try String.fetchOne(db, sql: "PRAGMA cipher_version")
          #expect(cipherVersion != nil)
          try db.execute(
            sql: "CREATE TABLE cipherEntries (id INTEGER PRIMARY KEY, value TEXT NOT NULL)"
          )
          try Entry.insert { Entry(id: 1, value: "Saved entry") }.execute(db)
        }
      }

      #expect(throws: DatabaseError.self) {
        try DatabaseQueue(path: path)
      }
      var incorrectConfiguration = Configuration()
      incorrectConfiguration.prepareDatabase { db in
        try db.usePassphrase("incorrect test passphrase")
      }
      #expect(throws: DatabaseError.self) {
        try DatabaseQueue(path: path, configuration: incorrectConfiguration)
      }

      let database = try DatabasePool(path: path, configuration: configuration)
      let values = try database.read { db in
        try Entry.select(\.value).fetchAll(db)
      }
      #expect(values == ["Saved entry"])
    }
  }
#endif
