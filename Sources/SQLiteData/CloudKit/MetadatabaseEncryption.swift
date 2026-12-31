#if canImport(CloudKit)
  public import Foundation
  import GRDB
  import StructuredQueries
  #if EXCLUDE_EXPORTS
    import StructuredQueriesCore
  #endif

  @available(iOS 17, macOS 14, tvOS 17, watchOS 10, *)
  extension SyncEngine {
    /// Supplies the passphrase for the local CloudKit metadatabase.
    ///
    /// Return the same nonempty passphrase each time the database is opened or attached. Store it
    /// under the same access policy as the main database key. The two passphrases can be different.
    public struct MetadatabaseEncryption: Sendable {
      private let passphrase: @Sendable () throws -> Data

      public init(passphrase: @escaping @Sendable () throws -> Data) {
        self.passphrase = passphrase
      }

      func passphraseData() throws -> Data {
        let data: Data
        do {
          data = try passphrase()
        } catch {
          throw MetadatabaseEncryptionError.passphraseUnavailable
        }
        guard !data.isEmpty, Int32(exactly: data.count) != nil
        else { throw MetadatabaseEncryptionError.invalidPassphrase }
        return data
      }
    }

    public enum MetadatabaseEncryptionError: LocalizedError {
      case sqlCipherRequired
      case fileBackedDatabaseRequired
      case passphraseUnavailable
      case invalidPassphrase
      case configurationRequired
      case mainDatabaseNotEncrypted
      case attachmentRequired
      case metadatabaseNotEncrypted

      public var errorDescription: String? {
        switch self {
        case .sqlCipherRequired:
          "CloudKit metadatabase encryption requires SQLCipher 4.12 or later."
        case .fileBackedDatabaseRequired:
          "CloudKit metadatabase encryption requires a file-backed main database."
        case .passphraseUnavailable:
          "The CloudKit metadatabase passphrase could not be loaded."
        case .invalidPassphrase:
          "The CloudKit metadatabase passphrase is empty or too large."
        case .configurationRequired:
          "An encrypted database requires CloudKit metadatabase encryption."
        case .mainDatabaseNotEncrypted:
          "Key the main database before attaching an encrypted CloudKit metadatabase."
        case .attachmentRequired:
          "Attach the matching encrypted CloudKit metadatabase in Configuration.prepareDatabase."
        case .metadatabaseNotEncrypted:
          "The attached CloudKit metadatabase is not encrypted."
        }
      }
    }
  }

  @available(iOS 17, macOS 14, tvOS 17, watchOS 10, *)
  extension Database {
    func validateMetadatabaseEncryption(_ encryption: SyncEngine.MetadatabaseEncryption?) throws {
      #if canImport(GRDBSQLCipher)
        guard let cipherStatus = try Int.fetchOne(self, sql: "PRAGMA main.cipher_status")
        else { throw SyncEngine.MetadatabaseEncryptionError.sqlCipherRequired }
        if encryption != nil {
          guard cipherStatus == 1
          else { throw SyncEngine.MetadatabaseEncryptionError.mainDatabaseNotEncrypted }
          _ = try Int.fetchOne(self, sql: "SELECT count(*) FROM main.sqlite_schema")
        } else if cipherStatus == 1 {
          throw SyncEngine.MetadatabaseEncryptionError.configurationRequired
        }
      #else
        if encryption != nil {
          throw SyncEngine.MetadatabaseEncryptionError.sqlCipherRequired
        }
      #endif
    }

    func validateEncryptedMetadatabaseAttachment(at url: URL) throws {
      guard !url.isInMemory
      else { throw SyncEngine.MetadatabaseEncryptionError.fileBackedDatabaseRequired }
      let path =
        try PragmaDatabaseList
        .where { $0.name.eq(String.sqliteDataCloudKitSchemaName) }
        .select(\.file)
        .fetchOne(self)
      let expectedURL = URL(filePath: url.path(percentEncoded: false)).resolvingSymlinksInPath()
      guard let path, URL(filePath: path).resolvingSymlinksInPath() == expectedURL
      else { throw SyncEngine.MetadatabaseEncryptionError.attachmentRequired }
      guard try Int.fetchOne(self, sql: "PRAGMA sqlitedata_icloud.cipher_status") == 1
      else { throw SyncEngine.MetadatabaseEncryptionError.metadatabaseNotEncrypted }
      _ = try Int.fetchOne(self, sql: "SELECT count(*) FROM sqlitedata_icloud.sqlite_schema")
    }

    func attachEncryptedMetadatabase(
      at url: URL, encryption: SyncEngine.MetadatabaseEncryption
    ) throws {
      let passphrase = try encryption.passphraseData()
      let database = try openMetadatabase(
        at: url,
        configuration: Configuration(),
        encryption: .init { passphrase }
      )
      try withExtendedLifetime(database) {
        // Resolve the key at execution so even expanded SQL traces contain only the function call.
        let name =
          "sqlitedata_icloud_key_\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
        let key = DatabaseFunction(name, argumentCount: 0) { _ in passphrase }
        add(function: key)
        defer { remove(function: key) }
        try execute(
          sql: "ATTACH DATABASE ? AS sqlitedata_icloud KEY \(name)()",
          arguments: [url.path(percentEncoded: false)]
        )
      }
      do {
        try validateEncryptedMetadatabaseAttachment(at: url)
      } catch {
        try? execute(sql: "DETACH DATABASE sqlitedata_icloud")
        throw error
      }
    }
  }
#endif
