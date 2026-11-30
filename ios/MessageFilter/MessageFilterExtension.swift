import IdentityLookup

/// iOS calls this for each SMS/MMS from a sender who isn't in your contacts.
/// Returning `.junk` moves the message to the Junk list with no notification.
///
/// Apple doesn't let this extension write anything or use the network, so it
/// only reads the settings and model the app saved, and decides on the spot.
final class MessageFilterExtension: ILMessageFilterExtension {
    /// Built once per filter process. If iOS keeps the process alive during a
    /// burst, the bombing detector inside it can also see the burst.
    fileprivate static let engine = SharedStore.loadEngine()
}

extension MessageFilterExtension: ILMessageFilterQueryHandling {
    func handle(
        _ queryRequest: ILMessageFilterQueryRequest,
        context: ILMessageFilterExtensionContext,
        completion: @escaping (ILMessageFilterQueryResponse) -> Void
    ) {
        let settings = SharedStore.loadSettings()
        let verdict = Self.engine.classify(
            sender: queryRequest.sender ?? "",
            body: queryRequest.messageBody ?? "",
            config: settings.engineConfig()
        )
        let response = ILMessageFilterQueryResponse()
        response.action = verdict.isSpam ? .junk : .allow
        completion(response)
    }
}
