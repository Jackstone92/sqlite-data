#if canImport(CloudKit) && canImport(GRDBSQLCipher)
  import Foundation
  import GRDB
  import SQLiteData
  import Testing

  struct MetadatabaseEncryptionMigrationTests {
    @available(iOS 17, macOS 14, tvOS 17, watchOS 10, *)
    @Test func opensExportedMetadataWithoutLosingSyncState() throws {
      let directory = URL.temporaryDirectory.appending(path: UUID().uuidString)
      try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: directory) }
      let container = "iCloud.co.pointfree.MetadataMigrationTests.\(UUID())"
      let mainURL = directory.appending(path: "main.sqlite")
      let metadataURL = directory.appending(path: ".main.metadata-\(container).sqlite")
      let replacementURL = directory.appending(path: "replacement.sqlite")
      let passphrase = Data("metadata migration test key".utf8)

      do {
        let database = try DatabasePool(path: mainURL.path)
        let engine = try SyncEngine(
          for: database, containerIdentifier: container, startImmediately: false
        )
        try engine.metadatabase.write { db in
          try db.execute(
            sql: """
              INSERT INTO sqlitedata_icloud_metadata (
                recordPrimaryKey, recordType, zoneName, ownerName,
                _lastKnownServerRecordAllFields, share, userModificationTime
              )
              VALUES ('1', 'entry', 'zone', 'owner', X'0102', X'0304', 100);
              INSERT INTO sqlitedata_icloud_pendingRecordZoneChanges (
                pendingRecordZoneChange, databaseScope
              ) VALUES (X'0506', 2);
              INSERT INTO sqlitedata_icloud_stateSerialization (scope, data)
              VALUES (2, 'saved sync state');
              """
          )
        }
      }

      do {
        let source = try DatabaseQueue(path: metadataURL.path)
        try source.writeWithoutTransaction { db in
          try db.execute(
            sql: "ATTACH DATABASE ? AS replacement KEY ?",
            arguments: [replacementURL.path, passphrase]
          )
          try db.execute(sql: "SELECT sqlcipher_export('replacement')")
          try db.execute(sql: "DETACH DATABASE replacement")
        }
      }

      let backupURL = directory.appending(path: "plaintext-backup.sqlite")
      try FileManager.default.moveItem(at: metadataURL, to: backupURL)
      // A fresh keyed main database represents an app that has already migrated its app data.
      let keyedMainURL = directory.appending(path: "keyed.sqlite")
      let keyedMetadataURL = directory.appending(path: ".keyed.metadata-\(container).sqlite")
      try FileManager.default.moveItem(at: replacementURL, to: keyedMetadataURL)
      let encryption = SyncEngine.MetadatabaseEncryption { passphrase }
      var configuration = Configuration()
      configuration.prepareDatabase { db in
        try db.usePassphrase("separate main test key")
        try db.attachMetadatabase(containerIdentifier: container, encryption: encryption)
      }
      let database = try DatabasePool(path: keyedMainURL.path, configuration: configuration)
      let engine = try SyncEngine(
        for: database,
        metadatabaseEncryption: encryption,
        containerIdentifier: container,
        startImmediately: false
      )

      let backup = try DatabaseQueue(path: backupURL.path)
      for table in [
        "grdb_migrations",
        "sqlitedata_icloud_metadata",
        "sqlitedata_icloud_pendingRecordZoneChanges",
        "sqlitedata_icloud_stateSerialization",
      ] {
        let sql = "SELECT * FROM \(table) ORDER BY rowid"
        let before = try backup.read { try Row.fetchAll($0, sql: sql) }
        let after = try engine.metadatabase.read { try Row.fetchAll($0, sql: sql) }
        #expect(!before.isEmpty)
        #expect(after == before)
      }
    }
  }
#endif
