package com.example.billing;

import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.sql.ResultSet;
import java.sql.Statement;
import org.springframework.web.bind.annotation.CrossOrigin;

@CrossOrigin(origins = "*")
public class BillingController {
    public ResultSet findInvoice(Statement stmt, String invoiceId) throws Exception {
        return stmt.executeQuery("SELECT * FROM invoices WHERE id = '" + invoiceId + "'");
    }

    public void runReport(String dir) throws Exception {
        Runtime.getRuntime().exec("sh -c ls " + dir);
    }

    public Object restorePayload(ObjectInputStream ois) throws Exception {
        return ois.readObject();
    }

    public byte[] weakDigest(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(data);
    }
}
