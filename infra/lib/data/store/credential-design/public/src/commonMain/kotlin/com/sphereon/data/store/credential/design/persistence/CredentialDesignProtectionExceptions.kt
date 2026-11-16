package com.sphereon.data.store.credential.design.persistence

/** The owner cannot safely change this design without a verified rebind. */
class CredentialDesignProtectedException(message: String) : IllegalStateException(message)

/** The backing owner cannot provide the required atomic protection boundary. */
class CredentialDesignOwnerUnavailableException(message: String) : IllegalStateException(message)

class CredentialDesignWriteConflictException(message: String) : IllegalStateException(message)
