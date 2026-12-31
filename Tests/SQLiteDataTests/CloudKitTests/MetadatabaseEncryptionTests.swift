#if canImport(CloudKit)
  import ConcurrencyExtras
  import Foundation
  import GRDB
  import SQLiteData
  import Testing

  struct MetadatabaseEncryptionTests {
    @Table("encryptedEntries") struct Entry {
      let id: Int
      var title: String
    }

    #if canImport(GRDBSQLCipher)
      @available(iOS 17, macOS 14, tvOS 17, watchOS 10, *)
      @Test func encryptedMetadataSurvivesRestart() async throws {
        let files = try DatabaseFiles()
        let traces = LockIsolated<[String]>([])
        var configuration = files.configuration
        configuration.prepareDatabase { db in
          db.trace { event in
            let sql = event.expandedDescription
            traces.withValue { $0.append(sql) }
          }
          try db.attachMetadatabase(
            containerIdentifier: files.container, encryption: files.encryption
          )
        }

        do {
          let database = try DatabasePool(path: files.main.path, configuration: configuration)
          try await database.write { db in
            try db.execute(
              sql:
                "CREATE TABLE encryptedEntries (id INTEGER PRIMARY KEY, title TEXT NOT NULL) STRICT"
            )
          }
          let syncEngine = try SyncEngine(
            for: database,
            tables: Entry.self,
            metadatabaseEncryption: files.encryption,
            containerIdentifier: files.container,
            startImmediately: false
          )
          try await syncEngine.start()
          try await syncEngine.processPendingDatabaseChanges(scope: .private)
          try await syncEngine.userDatabase.userWrite { db in
            try Entry.insert { Entry(id: 1, title: "Local entry") }.execute(db)
          }
          try await syncEngine.processPendingRecordZoneChanges(scope: .private)
          let record = try syncEngine.private.database.record(
            for: Entry.recordID(for: 1, zoneID: syncEngine.defaultZone.zoneID)
          )
          record.setValue("Cached field", forKey: "newField", at: record.userModificationTime + 1)
          try await syncEngine.modifyRecords(scope: .private, saving: [record]).notify()
          let metadata = try await database.read { try SyncMetadata.all.fetchAll($0) }
          #expect(
            metadata.first?._lastKnownServerRecordAllFields?.encryptedValues["newField"] as? String
              == "Cached field")
          syncEngine.stop()
        }

        #expect(throws: DatabaseError.self) {
          try DatabaseQueue(path: files.metadata.path)
        }
        var wrongKey = Configuration()
        wrongKey.prepareDatabase { try $0.usePassphrase("wrong metadata test key") }
        #expect(throws: DatabaseError.self) {
          try DatabaseQueue(path: files.metadata.path, configuration: wrongKey)
        }
        let database = try DatabasePool(path: files.main.path, configuration: configuration)
        let reopenedEngine = try SyncEngine(
          for: database,
          tables: Entry.self,
          metadatabaseEncryption: files.encryption,
          containerIdentifier: files.container,
          startImmediately: false
        )
        let metadata = try await reopenedEngine.metadatabase.read {
          try SyncMetadata.all.fetchAll($0)
        }
        #expect(
          metadata.first?._lastKnownServerRecordAllFields?.encryptedValues["newField"] as? String
            == "Cached field")
        #expect(traces.value.contains { $0.hasPrefix("ATTACH DATABASE") })
        #expect(!traces.value.contains { $0.contains(files.metadataPassphrase) })
      }

      @available(iOS 17, macOS 14, tvOS 17, watchOS 10, *)
      @Test func keyedMainRequiresMetadataConfigurationAndAttachment() throws {
        let files = try DatabaseFiles()
        let database = try DatabasePool(path: files.main.path, configuration: files.configuration)
        #expect(throws: SyncEngine.MetadatabaseEncryptionError.configurationRequired) {
          try SyncEngine(
            for: database, containerIdentifier: files.container, startImmediately: false)
        }
        #expect(throws: SyncEngine.MetadatabaseEncryptionError.attachmentRequired) {
          try SyncEngine(
            for: database,
            metadatabaseEncryption: files.encryption,
            containerIdentifier: files.container,
            startImmediately: false
          )
        }
        try database.writeWithoutTransaction { db in
          #expect(throws: SyncEngine.MetadatabaseEncryptionError.configurationRequired) {
            try db.attachMetadatabase(containerIdentifier: files.container)
          }
        }
        #expect(!FileManager.default.fileExists(atPath: files.metadata.path))
      }

      @available(iOS 17, macOS 14, tvOS 17, watchOS 10, *)
      @Test func existingPlaintextMetadataIsPreserved() throws {
        let files = try DatabaseFiles()
        let plaintext = try DatabaseQueue(path: files.metadata.path)
        try plaintext.write { db in
          try db.execute(sql: "CREATE TABLE existingState (value TEXT)")
          try db.execute(sql: "INSERT INTO existingState VALUES ('pending change')")
        }

        var configuration = files.configuration
        configuration.prepareDatabase { db in
          try db.attachMetadatabase(
            containerIdentifier: files.container, encryption: files.encryption
          )
        }
        #expect(throws: DatabaseError.self) {
          try DatabasePool(path: files.main.path, configuration: configuration)
        }
        let value = try plaintext.read {
          try String.fetchOne($0, sql: "SELECT value FROM existingState")
        }
        #expect(value == "pending change")
      }

      @available(iOS 17, macOS 14, tvOS 17, watchOS 10, *)
      private final class DatabaseFiles: Sendable {
        let directory = URL.temporaryDirectory.appending(path: UUID().uuidString)
        let container = "iCloud.co.pointfree.EncryptedMetadataTests.\(UUID())"
        let metadataPassphrase = "metadata test passphrase"

        var main: URL { directory.appending(path: "main.sqlite") }
        var metadata: URL {
          directory.appending(path: ".main.metadata-\(container).sqlite")
        }
        var encryption: SyncEngine.MetadatabaseEncryption {
          .init { [metadataPassphrase] in Data(metadataPassphrase.utf8) }
        }
        var configuration: Configuration {
          var configuration = Configuration()
          configuration.prepareDatabase { try $0.usePassphrase("main test passphrase") }
          return configuration
        }

        init() throws {
          try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        }

        deinit {
          try? FileManager.default.removeItem(at: directory)
        }
      }
    #else
      @available(iOS 17, macOS 14, tvOS 17, watchOS 10, *)
      @Test func encryptionRequiresSQLCipher() throws {
        let database = try DatabaseQueue()
        let encryption = SyncEngine.MetadatabaseEncryption { Data("unused".utf8) }
        #expect(throws: SyncEngine.MetadatabaseEncryptionError.sqlCipherRequired) {
          try SyncEngine(for: database, metadatabaseEncryption: encryption, startImmediately: false)
        }
      }
    #endif
  }
#endif
